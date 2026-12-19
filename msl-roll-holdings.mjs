/**
 * Roll scanner prefills from My Holdings groups (SL / MSL).
 */

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function legAvgCost(position) {
  if (!position) return null;
  return num(position.avgCost);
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

  let callStrike = group.callStrike != null ? num(group.callStrike) : null;
  let shortPutStrike = group.soldPutStrike != null ? num(group.soldPutStrike) : null;
  let longPutStrike = group.boughtPutStrike != null ? num(group.boughtPutStrike) : null;
  let entryCallCost = null;
  let shortPutCost = null;
  let longPutCost = null;

  const legs = group.legs || [];
  for (const leg of legs) {
    const pos = leg.position;
    if (!pos || pos.type !== 'option' || !pos.option) continue;
    const strike = num(pos.option.strike);
    const right = pos.option.right;
    const units = leg.units != null ? Number(leg.units) : 0;
    const avg = legAvgCost(pos);

    if (right === 'call' && units > 0) {
      if (callStrike == null) callStrike = strike;
      if (avg != null) entryCallCost = avg;
    }
    if (right === 'put' && units < 0) {
      shortPutStrike = strike != null ? strike : shortPutStrike;
      if (avg != null) shortPutCost = avg;
    }
    if (right === 'put' && units > 0) {
      longPutStrike = strike != null ? strike : longPutStrike;
      if (avg != null) longPutCost = avg;
    }
  }

  if (group.strategy === 'SL') {
    if (shortPutStrike == null && group.putStrike != null) shortPutStrike = num(group.putStrike);
    return {
      mode: 'sl',
      ticker,
      callStrike,
      shortPutStrike,
      longPutStrike: null,
      expiry: group.expiry || null,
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
    expiry: group.expiry || null,
    entryCallCost,
    entryPutSpreadCredit,
  };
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