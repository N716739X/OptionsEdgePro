/**
 * Roll scanner prefills from My Holdings groups (SL / MSL).
 */

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** Signed contracts: negative = short, positive = long (brokerage + manual groups). */
export function signedLegUnits(leg) {
  if (!leg) return 0;
  let u = leg.units;
  if (u != null && u !== 0 && Number.isFinite(Number(u))) return Number(u);
  const pos = leg.position;
  if (pos && pos.units != null && pos.units !== 0 && Number.isFinite(Number(pos.units))) {
    return Number(pos.units);
  }
  const qtyRaw = leg.qty != null ? leg.qty : (pos && pos.qty != null ? pos.qty : null);
  const qty = qtyRaw != null ? Math.abs(Number(qtyRaw)) : 0;
  if (!qty) return 0;
  const side = leg.side || (pos && pos.side);
  if (side === 'short') return -qty;
  if (side === 'long') return qty;
  return qty;
}

function legAvgCost(leg) {
  if (!leg) return null;
  const pos = leg.position || leg;
  return num(pos.avgCost);
}

function pickExpiry(group, legs) {
  if (group.expiry) return group.expiry;
  const expiries = [];
  for (const leg of legs) {
    const pos = leg.position;
    if (pos && pos.type === 'option' && pos.option && pos.option.expiry) {
      expiries.push(pos.option.expiry);
    }
  }
  if (!expiries.length) return null;
  expiries.sort();
  return expiries[0];
}

function metaStrike(group, ...keys) {
  for (const k of keys) {
    if (group[k] != null) {
      const n = num(group[k]);
      if (n != null) return n;
    }
  }
  return null;
}

/**
 * @param {object} group holdings strategy group (SL or MSL)
 * @returns {null | {
 *   mode: 'sl' | 'msl',
 *   ticker: string,
 *   callStrike: number | null,
 *   shortPutStrike: number | null,
 *   longPutStrike: number | null,
 *   expiry: string | null,
 *   entryCallCost: number | null,
 *   entryPutSpreadCredit: number | null,
 * }}
 */
export function rollPrefillFromHoldingGroup(group) {
  if (!group || (group.strategy !== 'SL' && group.strategy !== 'MSL')) return null;
  const ticker = String(group.symbol || '').toUpperCase();
  if (!ticker) return null;

  const legs = group.legs || [];
  let callStrike = metaStrike(group, 'callStrike');
  let shortPutStrike = metaStrike(group, 'soldPutStrike', 'soldStrike', 'shortPutStrike');
  let longPutStrike = metaStrike(group, 'boughtPutStrike', 'boughtStrike', 'longPutStrike');
  let entryCallCost = null;
  let shortPutCost = null;
  let longPutCost = null;

  const shortPutStrikes = [];
  const longPutStrikes = [];

  for (const leg of legs) {
    const pos = leg.position;
    if (!pos || pos.type !== 'option' || !pos.option) continue;
    const strike = num(pos.option.strike);
    const right = pos.option.right;
    const units = signedLegUnits(leg);
    const avg = legAvgCost(leg);

    if (right === 'call' && units > 0) {
      if (callStrike == null && strike != null) callStrike = strike;
      if (avg != null) entryCallCost = avg;
    }
    if (right === 'put') {
      if (units < 0) {
        if (strike != null) shortPutStrikes.push(strike);
        if (avg != null) shortPutCost = avg;
      } else if (units > 0) {
        if (strike != null) longPutStrikes.push(strike);
        if (avg != null) longPutCost = avg;
      }
    }
  }

  if (shortPutStrikes.length) {
    shortPutStrike = Math.max(...shortPutStrikes);
  }
  if (longPutStrikes.length) {
    longPutStrike = Math.min(...longPutStrikes);
  }

  const expiry = pickExpiry(group, legs);

  if (group.strategy === 'SL') {
    if (shortPutStrike == null) shortPutStrike = metaStrike(group, 'putStrike', 'strike');
    return {
      mode: 'sl',
      ticker,
      callStrike,
      shortPutStrike,
      longPutStrike: null,
      expiry,
      entryCallCost,
      entryPutSpreadCredit: null,
    };
  }

  let entryPutSpreadCredit = null;
  if (shortPutCost != null && longPutCost != null) {
    entryPutSpreadCredit = shortPutCost - longPutCost;
  }

  return {
    mode: 'msl',
    ticker,
    callStrike,
    shortPutStrike,
    longPutStrike,
    expiry,
    entryCallCost,
    entryPutSpreadCredit,
  };
}

/**
 * Ensure wantExp is present in expiration list (for dropdown + LEAPS scan).
 * @returns {{ expirations: string[], selected: string | null }}
 */
export function mslRollMergeExpirations(fetchedExps, wantExp) {
  const set = new Set((fetchedExps || []).filter(Boolean));
  const want = wantExp ? String(wantExp).trim() : '';
  if (want) set.add(want);
  const expirations = [...set].sort((a, b) => {
    const da = a, db = b;
    return da < db ? -1 : da > db ? 1 : 0;
  });
  return { expirations, selected: want || null };
}

/**
 * Plain-language roll window line for the modal header (live MR).
 */
export function formatMslRollWindowPlain({ mr, buyDivConfirmed, hasMR }) {
  if (buyDivConfirmed) {
    return 'Roll window open: buy divergence confirmed — you may scan roll-downs that pass Laura\'s pricing rules.';
  }
  if (hasMR && mr <= -2) {
    const s = mr > 0 ? '+' : '';
    return `Roll window open: MR ${s}${Number(mr).toFixed(2)} (≤ −2).`;
  }
  if (hasMR) {
    const s = mr > 0 ? '+' : '';
    return `Roll window closed: MR ${s}${Number(mr).toFixed(2)}, wait for −2 or a buy divergence.`;
  }
  return 'Roll window unknown: set 4H MR in TV MR Setup, or confirm buy divergence after your chart check.';
}