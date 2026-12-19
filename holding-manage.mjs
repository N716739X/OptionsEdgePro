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
  if (strat === 'SL') return num(group.putStrike) != null ? num(group.putStrike) : num(group.strike);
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
      return `LEAPS: ${dte} DTE — inside this app's safety guideline to review the position (roughly 90–120 DTE before expiry; not a Laura roll rule).`;
    }
    if (dte <= 120) {
      return `LEAPS: ${dte} DTE — approaching this app's 90–120 DTE safety review window (not a Laura roll rule).`;
    }
    return `LEAPS: ${dte} DTE — plenty of time before this app's 90–120 DTE safety review window.`;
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
    reasons.push('LEAPS inside the app 90 DTE safety review window');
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

function strikeMoney(k) {
  const n = num(k);
  if (n == null) return 'your strike';
  return `$${Number.isInteger(n) ? n : n.toFixed(2)}`;
}

export function mslRollWindowOpen(ctx) {
  const mr = num(ctx && ctx.mr);
  if (ctx && ctx.buyDivConfirmed) return true;
  return mr != null && mr <= -2;
}

export function holdingAlertFingerprint(alert) {
  if (!alert) return '';
  const sym = String(alert.symbol || '').toUpperCase();
  const pid = alert.positionId != null ? String(alert.positionId) : '';
  const params = alert.params && typeof alert.params === 'object' ? alert.params : {};
  const keys = Object.keys(params).sort();
  const paramStr = keys.map((k) => `${k}:${params[k]}`).join(',');
  return `${alert.type}|${sym}|${pid}|${paramStr}`;
}

/**
 * @param {Array<{ body: object }>} presets
 * @param {Array<object>} existing - rows from /api/holding-alerts
 */
export function planLauraHoldingAlerts(presets, existing) {
  const have = new Set(
    (existing || []).map((row) => holdingAlertFingerprint({
      type: row.type,
      symbol: row.symbol,
      positionId: row.positionId,
      params: row.params,
    })),
  );
  const toCreate = [];
  const skipped = [];
  for (const preset of presets || []) {
    const fp = holdingAlertFingerprint(preset.body);
    if (have.has(fp)) skipped.push(preset);
    else toCreate.push(preset);
  }
  return { toCreate, skipped };
}

function shortPutLegId(group) {
  return findLegPositionId(group, (p) => p.type === 'option' && p.option && p.option.right === 'put' && num(p.units) < 0);
}

function shortCallLegId(group) {
  return findLegPositionId(group, (p) => p.type === 'option' && p.option && p.option.right === 'call' && num(p.units) < 0);
}

function anyOptionLegId(group) {
  return findLegPositionId(group, (p) => p.type === 'option');
}

/** @returns {Array<{ label: string, kind: 'laura'|'safety', source: string, body: object }>} */
export function lauraHoldingAlertPresets(group) {
  const sym = String(group.symbol || '').toUpperCase();
  const strat = group.strategy;
  const presets = [];

  if (strat === 'MSL') {
    presets.push({
      label: `${sym} MR ≤ −2 (4H)`,
      kind: 'laura',
      source: 'ONBOARDING.md §MSL Adjust — roll only at −2 MR or buy divergence',
      description: `When ${sym} 4H MR hits −2, Laura opens the MSL roll window — use MSL Adjust instead of ad-hoc rolls.`,
      body: { type: 'mr_minus_2', symbol: sym, positionId: null, params: {} },
    });
    const spLeg = shortPutLegId(group);
    if (spLeg) {
      presets.push({
        label: `Short put within 10% of strike (credit decay)`,
        kind: 'laura',
        source: 'Laura tracks when the short put has decayed ~80–90% — spot near strike is your BTC/roll nudge',
        description: 'When spot closes within 10% of the short put, Laura treats it like the 10–20% of original credit zone — buy-to-close or roll the put, not hold blindly.',
        body: { type: 'option_near_strike_pct', symbol: sym, positionId: spLeg, params: { pct: 10 } },
      });
    }
    const optLeg = anyOptionLegId(group);
    if (optLeg) {
      presets.push({
        label: `Option ≤ 90 DTE reminder`,
        kind: 'safety',
        source: 'App safety guideline (90–120 DTE LEAPS review — not Laura roll rule)',
        body: { type: 'option_dte', symbol: sym, positionId: optLeg, params: { days: 90 } },
      });
    }
    return presets;
  }

  if (strat === 'CSP') {
    presets.push({
      label: `${sym} MR ≤ −2 (4H)`,
      kind: 'laura',
      source: 'ONBOARDING.md §Entry triggers — CSP income entry at MR ≤ −2',
      description: `When ${sym} 4H MR is −2 or lower, Laura flags the income entry zone for a new cash-secured put.`,
      body: { type: 'mr_minus_2', symbol: sym, positionId: null, params: {} },
    });
    const spLeg = shortPutLegId(group);
    if (spLeg) {
      presets.push({
        label: `Laura: 80–90% profit → buy to close`,
        kind: 'laura',
        source: 'ONBOARDING.md §CSP — pin GTC buy-to-close when 10–20% of credit remains',
        description: 'At ~14–21 DTE or when premium is mostly gone, Laura buys back the short put to keep 80–90% of the credit.',
        body: { type: 'option_dte', symbol: sym, positionId: spLeg, params: { days: 21 } },
      });
      presets.push({
        label: `Short put within 10% of strike`,
        kind: 'safety',
        source: 'App safety net — assignment risk near short put',
        description: 'When spot crowds your short put strike, assignment risk is elevated — Laura would close or roll.',
        body: { type: 'option_near_strike_pct', symbol: sym, positionId: spLeg, params: { pct: 10 } },
      });
    }
    const optLeg = anyOptionLegId(group);
    if (optLeg && !spLeg) {
      presets.push({
        label: `Income leg ≤ 21 DTE`,
        kind: 'safety',
        source: 'App income roll/close window (14–21 DTE); ONBOARDING.md §CSP buy-back 80–90%',
        description: 'Reminder as DTE shrinks — check 80–90% buy-to-close or roll the put.',
        body: { type: 'option_dte', symbol: sym, positionId: optLeg, params: { days: 21 } },
      });
    }
    return presets;
  }

  if (strat === 'CC') {
    presets.push({
      label: `${sym} MR ≥ +2 (4H)`,
      kind: 'laura',
      source: 'ONBOARDING.md §Entry triggers — covered call entry at MR ≥ +2',
      description: `When ${sym} 4H MR is +2 or above, Laura flags sell-side extension — informational for existing CC, entry signal for new calls.`,
      body: { type: 'mr_plus_2', symbol: sym, positionId: null, params: {} },
    });
    const scLeg = shortCallLegId(group);
    const callK = num(group.callStrike);
    let shortPrem = null;
    for (const leg of group.legs || []) {
      const pos = leg.position || {};
      if (pos.type === 'option' && pos.option && pos.option.right === 'call' && num(leg.units) < 0) {
        shortPrem = Math.abs(num(pos.avgCost) || 0);
        break;
      }
    }
    if (callK != null && shortPrem != null) {
      const be = Math.round((callK + shortPrem) * 100) / 100;
      presets.push({
        label: `Price at/above CC breakeven $${be}`,
        kind: 'laura',
        source: 'Laura CC roll rule — spot through breakeven (strike + premium)',
        description: `When ${sym} trades at or above ~$${be} (strike + credit), Laura expects a roll decision so shares are not called away blindly.`,
        body: { type: 'price_above', symbol: sym, positionId: null, params: { price: be } },
      });
    }
    if (scLeg) {
      presets.push({
        label: `Laura: 80–90% profit → buy to close`,
        kind: 'laura',
        source: 'ONBOARDING.md §CC — GTC buy-to-close when 10–20% of premium remains',
        description: 'Laura buys back the short call when 80–90% of the premium is captured — this DTE reminder prompts that review.',
        body: { type: 'option_dte', symbol: sym, positionId: scLeg, params: { days: 21 } },
      });
      presets.push({
        label: `Short call within 8% of strike`,
        kind: 'safety',
        source: 'App safety net — assignment risk near short call',
        description: 'When spot is within 8% of the short call strike, assignment is likely — Laura would roll or close.',
        body: { type: 'option_near_strike_pct', symbol: sym, positionId: scLeg, params: { pct: 8 } },
      });
    }
    const optLeg = anyOptionLegId(group);
    if (optLeg && !scLeg) {
      presets.push({
        label: `Short call ≤ 21 DTE`,
        kind: 'safety',
        source: 'App income roll/close window; ONBOARDING.md §CC buy-back 80–90%',
        description: 'Income window reminder — check buy-to-close at 80–90% profit or roll.',
        body: { type: 'option_dte', symbol: sym, positionId: optLeg, params: { days: 21 } },
      });
    }
    return presets;
  }

  if (strat === 'Collar') {
    const cap = num(group.callStrike);
    if (cap != null) {
      presets.push({
        label: `Price at/above cap ${strikeMoney(cap)}`,
        kind: 'laura',
        source: 'marketwatch-dev.html collarStatus — price through cap → roll collar forward',
        description: `When ${sym} trades through the collar cap (${strikeMoney(cap)}), Laura rolls the collar forward rather than capping gains.`,
        body: { type: 'price_above', symbol: sym, positionId: null, params: { price: cap } },
      });
    }
    const scLeg = shortCallLegId(group);
    if (scLeg) {
      presets.push({
        label: `Short call within 5% of strike`,
        kind: 'safety',
        source: 'App safety net — early assignment / cap approach',
        body: { type: 'option_near_strike_pct', symbol: sym, positionId: scLeg, params: { pct: 5 } },
      });
    }
    const optLeg = shortCallLegId(group) || anyOptionLegId(group);
    if (optLeg) {
      presets.push({
        label: `Collar short leg ≤ 21 DTE`,
        kind: 'safety',
        source: 'collarStatus DTE tag; Laura BTC 80–90% on short call (manage manually)',
        body: { type: 'option_dte', symbol: sym, positionId: optLeg, params: { days: 21 } },
      });
    }
    return presets;
  }

  if (strat === 'SL') {
    presets.push({
      label: `${sym} MR ≤ −2 (4H) — bottom signal`,
      kind: 'laura',
      source: 'ONBOARDING.md §4 — SL roll call down on bottom signal (~30¢ on the dollar); not a Laura DTE exit',
      description: `When ${sym} 4H MR hits −2, Laura treats it as a bottom signal to roll the long call down (~30¢ on the dollar), not an exit.`,
      body: { type: 'mr_minus_2', symbol: sym, positionId: null, params: {} },
    });
    const optLeg = anyOptionLegId(group);
    if (optLeg) {
      presets.push({
        label: `LEAPS ≤ 90 DTE reminder`,
        kind: 'safety',
        source: 'App safety guideline only — ONBOARDING.md has no Laura SL roll trigger; exit both legs if thesis breaks',
        body: { type: 'option_dte', symbol: sym, positionId: optLeg, params: { days: 90 } },
      });
    }
    return presets;
  }

  return presets;
}

/** @deprecated use hmLauraAlertPresets in browser sync */
export function holdingManageAlertPresets(group) {
  return lauraHoldingAlertPresets(group).map((p) => ({ label: p.label, body: p.body }));
}

function mslWhatToDo(group, ctx, spot, dte) {
  const sym = String(group.symbol || '').toUpperCase();
  const callK = num(group.callStrike);
  const soldPut = num(group.soldPutStrike);
  const longPut = num(group.boughtPutStrike);
  const rollOpen = mslRollWindowOpen(ctx);
  const shortPut = soldPut;

  if (shortPut != null && spot != null && spot < shortPut) {
    return {
      headline: `Urgent: ${sym} is below your short put at ${strikeMoney(shortPut)}. Check assignment risk and your long put floor before doing anything else.`,
      watchNext: rollOpen
        ? 'Roll window is open — use MSL Adjust only if you still want to roll down per Laura\'s rules.'
        : 'Roll window is still closed until MR hits −2 (or you confirm buy divergence).',
      urgency: 'act',
      mslAdjustReady: true,
    };
  }

  if (shortPut != null && spot != null) {
    const cush = cushionAboveStrike(spot, shortPut);
    if (cush && cush.pct < 3) {
      return {
        headline: `Watch closely: ${sym} is only ${cush.pct.toFixed(1)}% above your short put at ${strikeMoney(shortPut)}.`,
        watchNext: rollOpen
          ? 'Roll window is open — consider MSL Adjust if you plan to roll down.'
          : 'Next step: wait for MR −2 on the 4-hour chart (Laura\'s roll trigger).',
        urgency: 'watch',
        mslAdjustReady: rollOpen,
      };
    }
  }

  if (dte != null && dte <= 45) {
    return {
      headline: `Low time left (${dte} DTE): review this LEAPS MSL — decay speeds up in the last months.`,
      watchNext: rollOpen
        ? 'Roll window is open — MSL Adjust can price a roll down; keep the short put strike fixed.'
        : 'Still hold unless MR hits −2 or you confirm buy divergence on your chart.',
      urgency: 'watch',
      mslAdjustReady: rollOpen,
    };
  }

  if (rollOpen) {
    const callTxt = callK != null ? strikeMoney(callK) : 'your long call';
    const putTxt = longPut != null ? strikeMoney(longPut) : 'your long put';
    const soldTxt = soldPut != null ? strikeMoney(soldPut) : 'the short put';
    return {
      headline: `Roll window is open. Consider rolling the ${callTxt} call down (cost ≤30% of the strike gap) or the ${putTxt} long put down (credit ≥60% of the gap). Keep the ${soldTxt} sold put where it is.`,
      watchNext: 'Open MSL Adjust to scan strikes that pass Laura\'s pricing rules.',
      urgency: 'act',
      mslAdjustReady: true,
    };
  }

  return {
    headline: `Hold. Nothing to do until ${sym} hits MR −2 on the 4-hour chart${ctx && ctx.buyDivConfirmed ? ' (or you have buy divergence confirmed)' : ''}.`,
    watchNext: soldPut != null
      ? `Watch the short put at ${strikeMoney(soldPut)} and your long put floor at ${strikeMoney(longPut)}.`
      : 'Watch MR on the 4-hour chart — that is Laura\'s only roll trigger for an MSL.',
    urgency: 'hold',
    mslAdjustReady: false,
  };
}

function cspWhatToDo(group, ctx, spot, dte) {
  const sym = String(group.symbol || '').toUpperCase();
  const strike = num(group.strike);
  if (strike != null && spot != null && spot < strike) {
    return {
      headline: `${sym} is below your ${strikeMoney(strike)} short put — you may be assigned or need to roll.`,
      watchNext: 'Decide in your broker: take shares, roll the put, or close the trade.',
      urgency: 'act',
      mslAdjustReady: false,
    };
  }
  if (dte != null && dte <= 14) {
    return {
      headline: `Only ${dte} days left — income puts are usually rolled or closed in the last 14–21 days.`,
      watchNext: 'Laura: buy to close at 80–90% profit if you already collected most of the premium.',
      urgency: 'watch',
      mslAdjustReady: false,
    };
  }
  if (strike != null && spot != null) {
    const cush = cushionAboveStrike(spot, strike);
    if (cush && cush.pct < 5) {
      return {
        headline: `${sym} is getting close to your ${strikeMoney(strike)} put — cushion is thin (${cush.pct.toFixed(1)}%).`,
        watchNext: 'Plan your roll or assignment before price reaches the strike.',
        urgency: 'watch',
        mslAdjustReady: false,
      };
    }
  }
  return {
    headline: `Hold the short put. No action needed unless price nears ${strikeMoney(strike)} or expiry gets inside ~21 days.`,
    watchNext: 'Laura: buy to close at 80–90% profit, or roll in the 14–21 DTE window for income puts.',
    urgency: 'hold',
    mslAdjustReady: false,
  };
}

function ccWhatToDo(group, ctx, spot, dte) {
  const sym = String(group.symbol || '').toUpperCase();
  const callK = num(group.callStrike);
  const mr = num(ctx && ctx.mr);
  if (callK != null && spot != null && spot > callK) {
    return {
      headline: `${sym} is above your ${strikeMoney(callK)} short call — shares may be called away.`,
      watchNext: 'Laura: roll the call up/out, let shares go, or close the call in your broker.',
      urgency: 'act',
      mslAdjustReady: false,
    };
  }
  if (dte != null && dte <= 14) {
    return {
      headline: `Only ${dte} days left on the short call — usual time to roll or close income calls.`,
      watchNext: 'Laura: buy to close at 80–90% profit if the premium has mostly decayed.',
      urgency: 'watch',
      mslAdjustReady: false,
    };
  }
  if (callK != null && spot != null) {
    const dist = distanceBelowStrike(spot, callK);
    if (dist && dist.pct < 5) {
      return {
        headline: `${sym} is close to your ${strikeMoney(callK)} call — assignment risk is rising.`,
        watchNext: 'Decide whether to roll, close, or let shares get called.',
        urgency: 'watch',
        mslAdjustReady: false,
      };
    }
  }
  if (mr != null && mr >= 2) {
    return {
      headline: `MR is at +2 or higher — you are in Laura's covered-call zone. Hold unless you want to adjust the call.`,
      watchNext: 'New entries sell calls here; for an existing call, watch decay and the 14–21 DTE roll window.',
      urgency: 'hold',
      mslAdjustReady: false,
    };
  }
  return {
    headline: `Hold your shares and short call. Wait for expiry, profit target, or price to threaten ${strikeMoney(callK)}.`,
    watchNext: 'Laura sells calls at MR +2; manage this leg at 80–90% profit or in the last 14–21 DTE.',
    urgency: 'hold',
    mslAdjustReady: false,
  };
}

function slWhatToDo(group, _ctx, _spot, dte) {
  const sym = String(group.symbol || '').toUpperCase();
  if (dte != null && dte <= 90) {
    return {
      headline: `This LEAPS synthetic has ${dte} DTE — the app suggests a safety review (not a Laura roll rule).`,
      watchNext: 'Laura: close both legs together if the thesis breaks — there is no separate SL roll trigger in the course rules.',
      urgency: 'watch',
      mslAdjustReady: false,
    };
  }
  return {
    headline: `Hold the synthetic long on ${sym} unless your bullish thesis changes.`,
    watchNext: 'Exit both legs together if the story breaks (ONBOARDING.md exit language) — no Laura roll-down path like MSL.',
    urgency: 'hold',
    mslAdjustReady: false,
  };
}

function collarWhatToDo(group, _ctx, spot, dte) {
  const sym = String(group.symbol || '').toUpperCase();
  const cap = num(group.callStrike);
  const floor = num(group.putStrike);
  if (cap != null && spot != null && spot >= cap) {
    return {
      headline: `${sym} is at or above your ${strikeMoney(cap)} call cap — Laura says roll the whole collar forward in time (or buy the call back).`,
      watchNext: 'Early assignment risk on the short call — act in your broker, not just watch.',
      urgency: 'act',
      mslAdjustReady: false,
    };
  }
  if (floor != null && spot != null && spot <= floor) {
    return {
      headline: `${sym} is at or below your ${strikeMoney(floor)} put floor — the hedge is doing its job.`,
      watchNext: 'Gains are capped near the floor; hold unless you want to adjust the collar.',
      urgency: 'hold',
      mslAdjustReady: false,
    };
  }
  if (dte != null && dte <= 21) {
    return {
      headline: `Short-call leg has ${dte} DTE left — check if the call has decayed enough to buy back (Laura's 80–90% rule on the call).`,
      watchNext: 'If price nears cap + credit (decision point), Laura rolls the call up — see Collar tab for live status.',
      urgency: 'watch',
      mslAdjustReady: false,
    };
  }
  return {
    headline: `Hold — ${sym} is between your floor ${strikeMoney(floor)} and cap ${strikeMoney(cap)}.`,
    watchNext: 'Laura: no action in the band; watch cap approach and short-call profit for buy-to-close.',
    urgency: 'hold',
    mslAdjustReady: false,
  };
}

export function whatToDoNowForGroup(group, ctx) {
  const spot = num(ctx && ctx.underlyingPrice);
  const dte = ctx && ctx.dte != null ? ctx.dte : daysToExpiry(group.expiry, ctx && ctx.now);
  const strat = group.strategy;
  if (strat === 'MSL') return mslWhatToDo(group, ctx, spot, dte);
  if (strat === 'CSP') return cspWhatToDo(group, ctx, spot, dte);
  if (strat === 'CC') return ccWhatToDo(group, ctx, spot, dte);
  if (strat === 'SL') return slWhatToDo(group, ctx, spot, dte);
  if (strat === 'Collar') return collarWhatToDo(group, ctx, spot, dte);
  return {
    headline: 'Review this position in your broker.',
    watchNext: 'Connect alerts or refresh holdings for more context.',
    urgency: 'hold',
    mslAdjustReady: false,
  };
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

  const fullCtx = { ...ctx, dte, now };
  const whatToDo = whatToDoNowForGroup(group, fullCtx);
  const lauraPresets = lauraHoldingAlertPresets(group);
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
    action: actionSignalForGroup(group, fullCtx),
    whatToDo,
    lauraAlertPresets: lauraPresets,
    alertPresets: lauraPresets.map((p) => ({ label: p.label, body: p.body })),
    mslAdjustLink: group.strategy === 'MSL' && whatToDo.mslAdjustReady,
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