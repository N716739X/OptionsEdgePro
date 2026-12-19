/**
 * Manual holding groups and dissolved auto groups (overrides auto matcher).
 */

import { groupHoldingsByStrategy, positionSide } from './holding-strategies.mjs';

const STRATEGIES = new Set(['SL', 'MSL', 'CC', 'CSP', 'Collar', 'Custom']);

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function autoGroupKey(group) {
  const legPart = (group.legs || [])
    .map((l) => `${l.id || ''}:${l.units}`)
    .sort()
    .join(',');
  return `${group.strategy}|${group.accountId || ''}|${group.symbol}|${legPart}`;
}

function holdingsById(holdings) {
  const map = new Map();
  for (const h of holdings || []) {
    if (h && h.id) map.set(h.id, h);
  }
  return map;
}

/** Stable key when broker position ids change after refresh. */
export function legFingerprint(h) {
  if (!h) return '';
  const sym = String(h.symbol || '').toUpperCase();
  const acct = h.accountId || '';
  if (h.type === 'stock') return `${acct}|${sym}|stock`;
  const o = h.option || {};
  const right = o.right || '';
  const strike = o.strike != null ? String(o.strike) : '';
  const expiry = o.expiry || '';
  return `${acct}|${sym}|option|${right}|${strike}|${expiry}`;
}

function signOf(units) {
  const n = num(units);
  if (n == null || n === 0) return 0;
  return n > 0 ? 1 : -1;
}

function consumeUnits(pool, id, units) {
  const row = pool.find((p) => p.id === id);
  if (!row) return 0;
  const want = Math.abs(units);
  const have = Math.abs(row.units);
  const take = Math.min(want, have);
  if (take <= 0) return 0;
  const sign = signOf(units);
  if (signOf(row.units) !== sign) return 0;
  row.units -= sign * take;
  return take;
}

/**
 * Consume requested units across pool rows matching fingerprint (same side).
 * @returns {Array<{ id: string, position: object, units: number }>}
 */
function consumeFingerprint(pool, holdingsMap, fingerprint, unitsWanted) {
  const slices = [];
  if (!fingerprint) return slices;
  const sign = signOf(unitsWanted);
  let remaining = Math.abs(num(unitsWanted) || 0);
  if (!sign || !remaining) return slices;
  while (remaining > 0) {
    const row = pool.find((p) => {
      if (!p.units || signOf(p.units) !== sign) return false;
      return legFingerprint(p) === fingerprint;
    });
    if (!row) break;
    const take = Math.min(Math.abs(row.units), remaining);
    row.units -= sign * take;
    remaining -= take;
    const pos = holdingsMap.get(row.id) || row;
    slices.push({ id: row.id, position: pos, units: sign * take, qty: take });
  }
  return slices;
}

function legRowFromSlice(position, units) {
  return {
    ...position,
    units,
    qty: Math.abs(units),
    side: positionSide(units),
  };
}

function inferManualMeta(strategy, legs) {
  const meta = { expiry: null };
  const options = legs.filter((l) => l.position && l.position.type === 'option' && l.position.option);
  const expiries = [...new Set(options.map((l) => l.position.option.expiry).filter(Boolean))];
  if (expiries.length) meta.expiry = expiries.sort()[0];

  if (strategy === 'SL') {
    const call = legs.find((l) => l.units > 0 && l.position.option && l.position.option.right === 'call');
    const put = legs.find((l) => l.units < 0 && l.position.option && l.position.option.right === 'put');
    if (put) meta.putStrike = num(put.position.option.strike);
    if (call) meta.callStrike = num(call.position.option.strike);
    meta.strike = meta.putStrike != null ? meta.putStrike : meta.callStrike;
    meta.sameStrike = meta.callStrike != null && meta.putStrike != null && meta.callStrike === meta.putStrike;
  }
  if (strategy === 'MSL') {
    const call = legs.find((l) => l.units > 0 && l.position.option && l.position.option.right === 'call');
    const shortPuts = legs.filter((l) => l.units < 0 && l.position.option && l.position.option.right === 'put');
    const longPuts = legs.filter((l) => l.units > 0 && l.position.option && l.position.option.right === 'put');
    if (call) meta.callStrike = num(call.position.option.strike);
    if (shortPuts.length) {
      meta.soldPutStrike = Math.min(...shortPuts.map((l) => num(l.position.option.strike)).filter((x) => x != null));
    }
    if (longPuts.length) {
      meta.boughtPutStrike = Math.max(...longPuts.map((l) => num(l.position.option.strike)).filter((x) => x != null));
    }
  }
  if (strategy === 'CC' || strategy === 'Collar') {
    const sp = legs.find((l) => l.units < 0 && l.position.option && l.position.option.right === 'call');
    if (sp) meta.callStrike = num(sp.position.option.strike);
  }
  if (strategy === 'CSP') {
    const sp = legs.find((l) => l.units < 0 && l.position.option && l.position.option.right === 'put');
    if (sp) meta.strike = num(sp.position.option.strike);
  }
  if (strategy === 'Collar') {
    const lp = legs.find((l) => l.units > 0 && l.position.option && l.position.option.right === 'put');
    if (lp) meta.putStrike = num(lp.position.option.strike);
  }
  return meta;
}

export function normalizeOverridesPayload(raw) {
  const manualGroups = Array.isArray(raw && raw.manualGroups) ? raw.manualGroups : [];
  const dissolvedAutoKeys = Array.isArray(raw && raw.dissolvedAutoKeys) ? raw.dissolvedAutoKeys : [];
  return {
    manualGroups: manualGroups.filter((g) => g && g.id && STRATEGIES.has(g.strategy)),
    dissolvedAutoKeys: dissolvedAutoKeys.filter((k) => typeof k === 'string' && k.length > 0),
  };
}

export function validateManualGroupEntry(entry, holdingsMap) {
  if (!entry || !STRATEGIES.has(entry.strategy)) return { ok: false, error: 'Invalid strategy' };
  if (!Array.isArray(entry.legs) || !entry.legs.length) return { ok: false, error: 'Legs required' };
  for (const la of entry.legs) {
    const u = num(la.units);
    if (u == null || u === 0) return { ok: false, error: 'Invalid units on leg' };
    const byId = la.id && holdingsMap.has(la.id);
    const byFp = la.fingerprint && [...holdingsMap.values()].some((h) => legFingerprint(h) === la.fingerprint);
    if (!byId && !byFp) return { ok: false, error: `Unknown leg ${la.id || la.fingerprint}` };
  }
  return { ok: true };
}

export function manualGroupUnevenQtyNote(group) {
  if (!group || !group.manual) return null;
  const legs = group.legs || [];
  if (legs.length < 2) return null;
  const qtys = [...new Set(legs.map((l) => l.qty).filter((q) => q != null))];
  if (qtys.length <= 1) return null;
  return 'Uneven qty — contract counts differ across legs; confirm in your broker.';
}

function mergeLegSlices(slices) {
  const byKey = new Map();
  for (const s of slices) {
    const k = `${s.id}|${s.units > 0 ? 'L' : 'S'}`;
    const prev = byKey.get(k);
    if (!prev) byKey.set(k, { ...s });
    else {
      prev.units += s.units;
      prev.qty += s.qty;
      prev.side = positionSide(prev.units);
    }
  }
  return [...byKey.values()];
}

function buildManualGroup(entry, holdingsMap, pool) {
  const symbol = entry.symbol;
  const accountId = entry.accountId || null;
  const rawSlices = [];
  for (const la of entry.legs) {
    const requested = num(la.units);
    if (requested == null || requested === 0) continue;
    const fp = la.fingerprint
      || (holdingsMap.get(la.id) && legFingerprint(holdingsMap.get(la.id)))
      || null;
    let take = la.id ? consumeUnits(pool, la.id, requested) : 0;
    const sign = signOf(requested);
    if (take > 0) {
      const pos = holdingsMap.get(la.id) || pool.find((p) => p.id === la.id);
      rawSlices.push({
        id: la.id,
        position: pos,
        units: sign * take,
        qty: take,
        side: positionSide(sign * take),
      });
    }
    const stillNeed = Math.abs(requested) - take;
    if (stillNeed > 0 && fp) {
      const more = consumeFingerprint(pool, holdingsMap, fp, sign * stillNeed);
      rawSlices.push(...more.map((m) => ({
        ...m,
        side: positionSide(m.units),
      })));
    }
  }
  const legs = mergeLegSlices(rawSlices).map((l) => ({
    ...l,
    side: positionSide(l.units),
  }));
  if (!legs.length) return null;
  const meta = inferManualMeta(entry.strategy, legs);
  let netCost = 0;
  let hasCost = false;
  for (const leg of legs) {
    const u = num(leg.position.units);
    const c = num(leg.position.avgCost);
    if (c != null && u != null && u !== 0) {
      netCost += c * (leg.units / u);
      hasCost = true;
    }
  }
  return {
    id: entry.id,
    strategy: entry.strategy,
    symbol: symbol || (legs[0].position && legs[0].position.symbol),
    accountId,
    legs,
    netCost: hasCost ? netCost : null,
    manual: true,
    autoGroupKey: entry.id,
    ...meta,
  };
}

function explodeGroupToUngrouped(group, ungrouped) {
  for (const leg of group.legs || []) {
    const pos = leg.position || {};
    ungrouped.push(legRowFromSlice(pos, leg.units));
  }
}

/**
 * @param {object[]} holdings
 * @param {{ manualGroups?: object[], dissolvedAutoKeys?: string[] }} overrides
 */
export function collapseLegsForDisplay(legs) {
  const by = new Map();
  for (const leg of legs || []) {
    const pos = leg.position || leg;
    const fp = legFingerprint(pos);
    const side = leg.units > 0 ? 'L' : 'S';
    const k = `${fp}|${side}`;
    const prev = by.get(k);
    if (!prev) {
      by.set(k, {
        id: leg.id,
        position: pos,
        units: leg.units,
        qty: leg.qty,
        side: positionSide(leg.units),
      });
    } else {
      prev.units += leg.units;
      prev.qty += leg.qty;
      prev.side = positionSide(prev.units);
    }
  }
  return [...by.values()];
}

export function applyHoldingGroupOverrides(holdings, overrides) {
  const norm = reconcileManualGroupLegIds(overrides, holdings);
  const holdingsMap = holdingsById(holdings);
  const pool = (holdings || []).map((h) => ({ ...h, units: num(h.units) || 0 }));

  const manualBuilt = [];
  for (const entry of norm.manualGroups) {
    const built = buildManualGroup(entry, holdingsMap, pool);
    if (built) manualBuilt.push(built);
  }

  const remaining = pool
    .filter((p) => p.units !== 0)
    .map((h) => {
      const { units, ...rest } = h;
      return { ...rest, units };
    });

  const { groups: autoGroups, ungrouped: autoUngrouped } = groupHoldingsByStrategy(remaining);
  const dissolved = new Set(norm.dissolvedAutoKeys);
  const finalGroups = [...manualBuilt];
  const ungrouped = [...autoUngrouped];

  for (const g of autoGroups) {
    const key = autoGroupKey(g);
    const tagged = { ...g, autoGroupKey: key, manual: false };
    if (dissolved.has(key)) explodeGroupToUngrouped(tagged, ungrouped);
    else finalGroups.push(tagged);
  }

  const out = { groups: finalGroups, ungrouped };
  out.ungrouped = reconcileUngroupedHoldings(holdings, out);
  return out;
}

/** Every broker leg id must appear exactly once across groups + ungrouped. */
export function assertLegConservation(holdings, merged) {
  const expected = new Map();
  for (const h of holdings || []) {
    if (!h || !h.id) continue;
    expected.set(h.id, num(h.units) || 0);
  }
  const seen = new Map();
  const tally = (id, units) => {
    if (!id) return;
    seen.set(id, (seen.get(id) || 0) + (num(units) || 0));
  };
  for (const g of merged.groups || []) {
    for (const l of g.legs || []) tally(l.id, l.units);
  }
  for (const u of merged.ungrouped || []) tally(u.id, u.units);
  for (const [id, exp] of expected) {
    const got = seen.get(id) || 0;
    if (got !== exp) {
      return { ok: false, id, expected: exp, got };
    }
  }
  for (const [id, got] of seen) {
    if (!expected.has(id)) return { ok: false, id, expected: 0, got };
  }
  return { ok: true };
}

/** Assign any missing units back to ungrouped (never silently drop). */
export function reconcileUngroupedHoldings(holdings, merged) {
  const used = new Map();
  const tally = (id, units) => {
    if (!id) return;
    used.set(id, (used.get(id) || 0) + (num(units) || 0));
  };
  for (const g of merged.groups || []) {
    for (const l of g.legs || []) tally(l.id, l.units);
  }
  for (const u of merged.ungrouped || []) tally(u.id, u.units);
  const ungrouped = (merged.ungrouped || []).slice();
  const uById = new Map();
  for (const u of ungrouped) {
    if (u && u.id) uById.set(u.id, u);
  }
  for (const h of holdings || []) {
    if (!h || !h.id) continue;
    const exp = num(h.units) || 0;
    const got = used.get(h.id) || 0;
    const diff = exp - got;
    if (diff === 0) continue;
    const existing = uById.get(h.id);
    if (existing) existing.units = diff;
    else {
      const row = legRowFromSlice(h, diff);
      row.id = h.id;
      ungrouped.push(row);
      uById.set(h.id, row);
    }
    used.set(h.id, exp);
  }
  return ungrouped.filter((u) => u.units !== 0);
}

/** Refresh stale leg ids on manual override entries after holdings refresh. */
export function reconcileManualGroupLegIds(overrides, holdings) {
  const norm = normalizeOverridesPayload(overrides || {});
  const fps = new Map();
  for (const h of holdings || []) {
    if (!h || !h.id) continue;
    const fp = legFingerprint(h);
    if (!fps.has(fp)) fps.set(fp, h.id);
  }
  for (const g of norm.manualGroups) {
    for (const la of g.legs || []) {
      if (la.id && holdings.some((h) => h.id === la.id)) continue;
      const fp = la.fingerprint;
      if (fp && fps.has(fp)) la.id = fps.get(fp);
    }
  }
  return norm;
}