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

function consumeUnits(pool, id, units) {
  const row = pool.find((p) => p.id === id);
  if (!row) return 0;
  const want = Math.abs(units);
  const have = Math.abs(row.units);
  const take = Math.min(want, have);
  if (take <= 0) return 0;
  const sign = units > 0 ? 1 : -1;
  row.units -= sign * take;
  return take;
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
    const sp = legs.find((l) => l.units < 0 && l.position.option && l.position.option.right === 'put');
    const bp = legs.find((l) => l.units > 0 && l.position.option && l.position.option.right === 'put');
    if (call) meta.callStrike = num(call.position.option.strike);
    if (sp) meta.soldPutStrike = num(sp.position.option.strike);
    if (bp) meta.boughtPutStrike = num(bp.position.option.strike);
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
    if (!la.id || !holdingsMap.has(la.id)) return { ok: false, error: `Unknown leg ${la.id}` };
    const u = num(la.units);
    if (u == null || u === 0) return { ok: false, error: 'Invalid units on leg' };
  }
  return { ok: true };
}

function buildManualGroup(entry, holdingsMap, pool) {
  const symbol = entry.symbol;
  const accountId = entry.accountId || null;
  const legs = [];
  for (const la of entry.legs) {
    const pos = holdingsMap.get(la.id);
    const take = consumeUnits(pool, la.id, num(la.units));
    if (take <= 0) continue;
    const sign = num(la.units) > 0 ? 1 : -1;
    legs.push({
      id: la.id,
      position: pos,
      units: sign * take,
      qty: take,
      side: positionSide(sign * take),
    });
  }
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
export function applyHoldingGroupOverrides(holdings, overrides) {
  const norm = normalizeOverridesPayload(overrides || {});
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

  return { groups: finalGroups, ungrouped };
}