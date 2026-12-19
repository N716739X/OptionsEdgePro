/**
 * Management signals for held brokerage strategy groups (no entry grades).
 */

import { daysToExpiry } from './snaptrade-holdings.mjs';

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** Option contracts vs stock shares multiplier for SnapTrade per-share marks. */
export function positionContractMultiplier(position) {
  return position && position.type === 'option' ? 100 : 1;
}

export function positionMarketValue(position) {
  if (!position) return null;
  const units = num(position.units);
  const px = num(position.price);
  if (units == null || px == null) return null;
  return units * px * positionContractMultiplier(position);
}

export function positionCostTotal(position) {
  if (!position) return null;
  const units = num(position.units);
  const c = num(position.avgCost);
  if (units == null || c == null) return null;
  return units * c * positionContractMultiplier(position);
}

export function positionOpenPnl(position) {
  const direct = num(position && position.openPnl);
  if (direct != null) return direct;
  const mv = positionMarketValue(position);
  const cost = positionCostTotal(position);
  if (mv == null || cost == null) return null;
  return mv - cost;
}

/**
 * @param {object} group - from groupHoldingsByStrategy
 * @returns {{ marketValue: number|null, costBasis: number|null, openPnl: number|null, partial: boolean }}
 */
export function summarizeGroupPnl(group) {
  let mv = 0;
  let cost = 0;
  let pnl = 0;
  let hasMv = false;
  let hasCost = false;
  let hasPnl = false;
  let partial = false;

  for (const leg of group.legs || []) {
    const pos = Object.assign({}, leg.position, { units: leg.units });
    const legMv = positionMarketValue(pos);
    const legCost = positionCostTotal(pos);
    const legPnl = positionOpenPnl(pos);
    if (legMv != null) { mv += legMv; hasMv = true; } else partial = true;
    if (legCost != null) { cost += legCost; hasCost = true; } else partial = true;
    if (legPnl != null) { pnl += legPnl; hasPnl = true; } else partial = true;
  }

  const allPnlFromLegs = (group.legs || []).every((leg) => {
    const pos = Object.assign({}, leg.position, { units: leg.units });
    return positionOpenPnl(pos) != null;
  });

  return {
    marketValue: hasMv ? mv : null,
    costBasis: hasCost ? cost : null,
    openPnl: allPnlFromLegs && hasPnl ? pnl : null,
    partial,
  };
}

export function cushionAboveStrike(spot, strike) {
  const s = num(spot);
  const k = num(strike);
  if (s == null || k == null || k <= 0) return null;
  const dollars = s - k;
  const pct = (dollars / k) * 100;
  return { dollars, pct };
}

export function distanceBelowStrike(spot, strike) {
  const s = num(spot);
  const k = num(strike);
  if (s == null || k == null || s <= 0) return null;
  const dollars = k - s;
  const pct = (dollars / s) * 100;
  return { dollars, pct };
}

export function shortPutStrikeForGroup(group) {
  const strat = group && group.strategy;
  if (strat === 'CSP') return num(group.strike);
  if (strat === 'MSL') return num(group.soldPutStrike);
  if (strat === 'SL') return num(group.strike);
  return null;
}

export function shortCallStrikeForGroup(group) {
  const strat = group && group.strategy;
  if (strat === 'CC' || strat === 'Collar') return num(group.callStrike);
  return null;
}

export function longPutFloorForGroup(group) {
  if (group && group.strategy === 'Collar') return num(group.putStrike);
  if (group && group.strategy === 'MSL') return num(group.boughtPutStrike);
  return null;
}

export function isIncomeStrategy(strategy) {
  return strategy === 'CSP' || strategy === 'CC';
}

export function isLeapsStrategy(strategy) {
  return strategy === 'SL' || strategy === 'MSL';
}

export function rollTimingNote(strategy, dte) {
  if (dte == null) return 'Expiry date unknown — confirm DTE in your broker.';
  if (isIncomeStrategy(strategy)) {
    if (dte <= 21) {
      return `Income trade: ${dte} DTE — inside the usual 14–21 DTE roll/close window.`;
    }
    if (dte <= 35) {
      return `Income trade: ${dte} DTE — approaching the 14–21 DTE roll/close window.`;
    }
    return `Income trade: ${dte} DTE — roll/close window typically starts around 14–21 DTE.`;
  }
  if (isLeapsStrategy(strategy)) {
    if (dte <= 90) {
      return `LEAPS: ${dte} DTE — inside Laura's typical 90–120 DTE roll review window.`;
    }
    if (dte <= 120) {
      return `LEAPS: ${dte} DTE — approaching the 90–120 DTE roll review window.`;
    }
    return `LEAPS: ${dte} DTE — plenty of time before the usual 90–120 DTE roll window.`;
  }
  if (strategy === 'Collar') {
    if (dte <= 21) return `Collar: ${dte} DTE — short-call leg near roll/close territory (14–21 DTE).`;
    return `Collar: ${dte} DTE — monitor the short call; rolls often happen in the 14–21 DTE window.`;
  }
  return `${dte} DTE remaining.`;
}

export function mslMaxRiskZoneText(boughtPut, soldPut) {
  const bp = num(boughtPut);
  const sp = num(soldPut);
  if (bp == null || sp == null) return null;
  return `Max-risk zone: below $${bp.toFixed(2)} (long put floor); assignment band between $${sp.toFixed(2)} and $${bp.toFixed(2)} if shares are put to you.`;
}

/**
 * @returns {'Hold'|'Watch'|'Roll / Close'}
 */
export function actionSignalForGroup(group, ctx) {
  const spot = num(ctx && ctx.underlyingPrice);
  const dte = ctx && ctx.dte != null ? ctx.dte : daysToExpiry(group.expiry, ctx && ctx.now);
  const mr = num(ctx && ctx.mr);
  const strat = group.strategy;

  const shortPut = shortPutStrikeForGroup(group);
  const shortCall = shortCallStrikeForGroup(group);

  const reasons = [];

  if (shortPut != null && spot != null) {
    const cush = cushionAboveStrike(spot, shortPut);
    if (cush) {
      if (cush.pct < 3) {
        reasons.push('spot is very close to the short put strike');
      } else if (cush.pct < 10) {
        reasons.push('cushion above the short put is thin');
      }
    }
    if (spot < shortPut) reasons.push('spot is below the short put strike');
  }

  if (shortCall != null && spot != null) {
    const dist = distanceBelowStrike(spot, shortCall);
    if (dist && dist.pct < 3) reasons.push('spot is near the short call (assignment risk)');
    else if (dist && dist.pct < 8) reasons.push('underlying is closing in on the short call');
    if (spot > shortCall) reasons.push('spot is above the short call strike');
  }

  if (isIncomeStrategy(strat) && dte != null && dte <= 14) {
    reasons.push('inside the income roll/close window');
  }
  if (isLeapsStrategy(strat) && dte != null && dte <= 90) {
    reasons.push('LEAPS inside the 90 DTE roll review window');
  }

  if (mr != null) {
    if (shortPut != null && mr <= -2) reasons.push('MR is deeply oversold (−2)');
    if (shortCall != null && mr >= 2) reasons.push('MR is extended (+2)');
  }

  let signal = 'Hold';
  if (reasons.some((r) => r.includes('below') || r.includes('very close') || r.includes('inside the income') || r.includes('above the short call'))) {
    signal = 'Roll / Close';
  } else if (reasons.length > 0) {
    signal = 'Watch';
  }

  const reason = reasons.length
    ? `${signal} because ${reasons[0]}${reasons.length > 1 ? ` and ${reasons.slice(1).join(', ')}` : ''}.`
    : 'Hold — cushion, timing, and MR look comfortable for now.';

  return { signal, reason };
}

export function findLegPositionId(group, predicate) {
  for (const leg of group.legs || []) {
    const pos = leg.position || {};
    if (predicate(pos, leg)) return leg.id || pos.id || null;
  }
  return null;
}

export function holdingManageAlertPresets(group) {
  const presets = [];
  const sym = String(group.symbol || '').toUpperCase();
  const shortPutLeg = findLegPositionId(group, (p) => p.type === 'option' && p.option && p.option.right === 'put' && num(p.units) < 0);
  const anyOptLeg = findLegPositionId(group, (p) => p.type === 'option');

  if (shortPutLeg) {
    presets.push({
      label: 'Alert if within 10% of short put',
      body: { type: 'option_near_strike_pct', symbol: sym, positionId: shortPutLeg, params: { pct: 10 } },
    });
  }
  presets.push({
    label: 'Alert at MR −2',
    body: { type: 'mr_minus_2', symbol: sym, positionId: null, params: {} },
  });
  if (anyOptLeg) {
    presets.push({
      label: 'Alert at 21 DTE',
      body: { type: 'option_dte', symbol: sym, positionId: anyOptLeg, params: { days: 21 } },
    });
  }
  return presets;
}

/**
 * @param {object} group
 * @param {object} ctx - { underlyingPrice, underlyingPriceLabel, mr, mrLabel, now, optionQuoteNote }
 */
export function computeHoldingManageSnapshot(group, ctx) {
  const now = (ctx && ctx.now) || new Date();
  const dte = daysToExpiry(group.expiry, now);
  const pnl = summarizeGroupPnl(group);
  const spot = num(ctx && ctx.underlyingPrice);
  const mr = num(ctx && ctx.mr);

  const snapshot = {
    strategy: group.strategy,
    symbol: group.symbol,
    expiry: group.expiry || null,
    dte,
    rollNote: rollTimingNote(group.strategy, dte),
    underlyingPrice: spot,
    underlyingPriceLabel: (ctx && ctx.underlyingPriceLabel) || null,
    optionQuoteNote: (ctx && ctx.optionQuoteNote) || null,
    pnl,
    mr: mr != null ? mr : null,
    mrLabel: (ctx && ctx.mrLabel) || (mr != null ? String(mr) : 'No MR feed'),
    cushions: [],
    action: actionSignalForGroup(group, { ...ctx, dte, now }),
    alertPresets: holdingManageAlertPresets(group),
    mslAdjustLink: group.strategy === 'MSL',
  };

  const shortPut = shortPutStrikeForGroup(group);
  if (shortPut != null && spot != null) {
    const cush = cushionAboveStrike(spot, shortPut);
    snapshot.cushions.push({
      kind: 'short_put',
      strike: shortPut,
      ...cush,
      label: `Underlying $${spot.toFixed(2)} is $${cush.dollars.toFixed(2)} (${cush.pct.toFixed(1)}%) above short put $${shortPut}`,
    });
  }

  if (group.strategy === 'MSL') {
    const bp = num(group.boughtPutStrike);
    const sp = num(group.soldPutStrike);
    if (bp != null) {
      snapshot.cushions.push({
        kind: 'long_put_floor',
        strike: bp,
        label: `Protective long put at $${bp}`,
      });
    }
    const zone = mslMaxRiskZoneText(bp, sp);
    if (zone) snapshot.mslRiskZone = zone;
  }

  const shortCall = shortCallStrikeForGroup(group);
  if (shortCall != null && spot != null) {
    const dist = distanceBelowStrike(spot, shortCall);
    snapshot.cushions.push({
      kind: 'short_call',
      strike: shortCall,
      ...dist,
      label: `Underlying is $${dist.dollars.toFixed(2)} (${dist.pct.toFixed(1)}%) below short call $${shortCall}`,
    });
  }

  const collarFloor = group.strategy === 'Collar' ? num(group.putStrike) : null;
  if (collarFloor != null && spot != null) {
    const above = cushionAboveStrike(spot, collarFloor);
    snapshot.cushions.push({
      kind: 'collar_put_floor',
      strike: collarFloor,
      ...above,
      label: `Collar long-put floor $${collarFloor} — spot ${above.pct >= 0 ? 'above' : 'below'} floor by ${Math.abs(above.pct).toFixed(1)}%`,
    });
  }

  return snapshot;
}