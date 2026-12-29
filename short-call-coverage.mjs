/**
 * Whether a proposed short call is covered by synced brokerage holdings (shares or qualifying long calls).
 * SYNC: scripts/sync-short-call-coverage-front.mjs → marketwatch-dev.html
 */

import { groupHoldingsByStrategy } from './holding-strategies.mjs';

function sccNum(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function normTicker(t) {
  return String(t || '').trim().toUpperCase();
}

function isoDay(iso) {
  if (!iso) return '';
  return String(iso).slice(0, 10);
}

function expiryAtOrAfter(longExpiry, shortExpiry) {
  return isoDay(longExpiry).localeCompare(isoDay(shortExpiry)) >= 0;
}

export function monthYearExpiryLabel(iso) {
  const day = isoDay(iso);
  if (!day) return '—';
  const dt = new Date(day + 'T12:00:00Z');
  if (Number.isNaN(dt.getTime())) return day;
  return dt.toLocaleString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
}

export function buildSlMslLongCallLegIds(holdings) {
  const sl = new Set();
  const msl = new Set();
  const { groups } = groupHoldingsByStrategy(holdings || []);
  for (const g of groups) {
    if (g.strategy !== 'SL' && g.strategy !== 'MSL') continue;
    for (const l of g.legs || []) {
      const pos = l.position || l;
      if (!pos || pos.type !== 'option') continue;
      if (!pos.option || pos.option.right !== 'call') continue;
      if ((l.units != null ? l.units : pos.units) <= 0) continue;
      if (g.strategy === 'SL') sl.add(pos.id);
      else msl.add(pos.id);
    }
  }
  return { sl, msl };
}

function filterTickerHoldings(holdings, ticker) {
  const sym = normTicker(ticker);
  return (holdings || []).filter((h) => h && normTicker(h.symbol) === sym);
}

function longCallStrategyTag(id, slIds, mslIds) {
  if (mslIds.has(id)) return 'MSL';
  if (slIds.has(id)) return 'SL';
  return null;
}

/**
 * @param {object[]} holdings — normalized SnapTrade rows for one user
 * @param {{ ticker: string, shortStrike: number, shortExpiry: string, contractsNeeded?: number, slLegIds?: Set, mslLegIds?: Set }} opts
 */
export function evaluateShortCallCoverage(holdings, opts) {
  const ticker = normTicker(opts && opts.ticker);
  const shortStrike = sccNum(opts && opts.shortStrike);
  const shortExpiry = isoDay(opts && opts.shortExpiry);
  const contractsNeeded = Math.max(1, sccNum(opts && opts.contractsNeeded) || 1);
  const slIds = (opts && opts.slLegIds) || new Set();
  const mslIds = (opts && opts.mslLegIds) || new Set();

  if (!ticker || shortStrike == null || !shortExpiry) {
    return {
      status: 'unavailable',
      contractsNeeded,
      contractsCovered: 0,
      covered: false,
      primaryLine: null,
      assignmentNote: null,
      qualifyHint: null,
    };
  }

  const rows = filterTickerHoldings(holdings, ticker);
  let stockShares = 0;
  const longCalls = [];
  const existingShorts = [];

  for (const h of rows) {
    const units = sccNum(h.units);
    if (units == null || units === 0) continue;
    if (h.type === 'stock' && units > 0) {
      stockShares += units;
      continue;
    }
    if (h.type !== 'option' || !h.option) continue;
    if (h.option.right === 'call') {
      if (units > 0) {
        longCalls.push({
          id: h.id,
          remaining: units,
          strike: sccNum(h.option.strike),
          expiry: isoDay(h.option.expiry),
          strategy: longCallStrategyTag(h.id, slIds, mslIds),
        });
      } else {
        existingShorts.push({
          remaining: Math.abs(units),
          strike: sccNum(h.option.strike),
          expiry: isoDay(h.option.expiry),
        });
      }
    }
  }

  longCalls.sort((a, b) => {
    if (a.expiry !== b.expiry) return b.expiry.localeCompare(a.expiry);
    return (b.strike || 0) - (a.strike || 0);
  });

  function consumeForShort(sc, count) {
    let left = count;
    const usedShares = { shares: 0, contracts: 0 };
    const usedCalls = [];

    while (left > 0 && stockShares >= 100) {
      stockShares -= 100;
      usedShares.shares += 100;
      usedShares.contracts += 1;
      left -= 1;
    }

    while (left > 0) {
      let picked = null;
      for (const lc of longCalls) {
        if (lc.remaining <= 0) continue;
        if (lc.strike == null || lc.strike > sc.strike) continue;
        if (!expiryAtOrAfter(lc.expiry, sc.expiry)) continue;
        picked = lc;
        break;
      }
      if (!picked) break;
      picked.remaining -= 1;
      const prior = usedCalls.find((u) => u.id === picked.id);
      if (prior) prior.contracts += 1;
      else {
        usedCalls.push({
          id: picked.id,
          contracts: 1,
          strike: picked.strike,
          expiry: picked.expiry,
          strategy: picked.strategy,
        });
      }
      left -= 1;
    }
    return { left, usedShares, usedCalls };
  }

  for (const sc of existingShorts) {
    if (sc.strike == null || !sc.expiry) continue;
    consumeForShort(sc, sc.remaining);
  }

  const proposal = { strike: shortStrike, expiry: shortExpiry };
  const { left, usedShares, usedCalls } = consumeForShort(proposal, contractsNeeded);
  const covered = left <= 0;

  const totalShareContracts = Math.floor(
    (rows.filter((h) => h.type === 'stock' && sccNum(h.units) > 0).reduce((s, h) => s + sccNum(h.units), 0)) / 100,
  );

  let primaryLine = null;
  let assignmentNote = null;

  if (covered) {
    if (usedCalls.length > 0) {
      const u = usedCalls[0];
      const strat =
        u.strategy === 'MSL' ? 'MSL leg' : u.strategy === 'SL' ? 'SL leg' : 'long call';
      primaryLine =
        `Covered by your ${monthYearExpiryLabel(u.expiry)} $${u.strike} call (${strat})`;
      assignmentNote =
        'If this short call is assigned, you\'d exercise or sell the long call — not deliver shares.';
    } else if (usedShares.contracts > 0) {
      const totalShares = rows
        .filter((h) => h.type === 'stock' && sccNum(h.units) > 0)
        .reduce((s, h) => s + sccNum(h.units), 0);
      primaryLine =
        `Covered by your ${totalShares} ${ticker} shares (${totalShareContracts} collar${totalShareContracts === 1 ? '' : 's'})`;
    }
  }

  let qualifyHint = null;
  if (!covered) {
    qualifyHint =
      `Need at least ${contractsNeeded * 100} ${ticker} shares, or a long call with strike ≤ ${shortStrike} expiring on or after ${monthYearExpiryLabel(shortExpiry)}.`;
  }

  return {
    status: covered ? 'covered' : 'uncovered',
    contractsNeeded,
    contractsCovered: contractsNeeded - left,
    covered,
    primaryLine,
    assignmentNote,
    qualifyHint,
    totalShareContracts,
  };
}

/**
 * @param {'unavailable'|'covered'|'uncovered'} ctx.status
 */
export function shortCallCoverageCritLabel(ctx, mode) {
  const perUnit = mode === 'cc' ? 'short call' : 'collar';
  if (!ctx || ctx.status === 'unavailable') {
    return {
      labelHtml:
        '<strong>Covered:</strong> own 100 shares (or a deep-ITM LEAP) per ' + perUnit + ' — never naked. ' +
        '<span style="color:var(--text-muted)">Not scored — the app can\'t see your shares.</span>',
      valStr: '1:100',
      rowAttrs: ' style="border-left:3px solid var(--border2)"',
      uncovered: false,
    };
  }
  if (ctx.status === 'covered') {
    let html =
      '<strong>Covered:</strong> ' + ctx.primaryLine +
      ' <span style="color:var(--text-muted);font-weight:400">Not scored.</span>';
    if (ctx.assignmentNote) {
      html +=
        ' <span style="color:var(--text-muted);font-weight:400;display:block;margin-top:4px;font-size:11px;line-height:1.4">' +
        ctx.assignmentNote + '</span>';
    }
    return { labelHtml: html, valStr: '✓', rowAttrs: ' style="border-left:3px solid var(--green)"', uncovered: false };
  }
  return {
    labelHtml:
      '<strong style="color:var(--yellow)">Not covered</strong> — this short call would be naked. ' +
      (ctx.qualifyHint || '') +
      ' <span style="color:var(--text-muted);font-weight:400">Not scored.</span>',
    valStr: 'Naked',
    rowAttrs: ' style="border-left:3px solid var(--yellow)"',
    uncovered: true,
  };
}