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

function symbolAccountKey(symbol, accountId) {
  return `${accountId || ''}|${String(symbol || '').toUpperCase()}`;
}

function resolveHoldingRow(la, holdingsMap) {
  if (la.id && holdingsMap.has(la.id)) return holdingsMap.get(la.id);
  if (la.fingerprint) {
    for (const h of holdingsMap.values()) {
      if (legFingerprint(h) === la.fingerprint) return h;
    }
  }
  return null;
}

/** Rows the user selected (or legacy override legs), with broker units. */
function legRowsFromEntries(entries, holdingsMap) {
  const rows = [];
  for (const la of entries || []) {
    const h = resolveHoldingRow(la, holdingsMap);
    if (!h) continue;
    const u = num(la.units) != null ? num(la.units) : num(h.units);
    if (!u) continue;
    rows.push({
      id: h.id,
      h,
      units: u,
      fingerprint: la.fingerprint || legFingerprint(h),
    });
  }
  return rows;
}

function sumRoleQty(rows, role) {
  let n = 0;
  for (const row of rows) {
    const h = row.h;
    const u = num(row.units);
    if (!u) continue;
    if (role === 'stock' && h.type === 'stock' && u > 0) n += u;
    if (role === 'longCall' && h.type === 'option' && h.option?.right === 'call' && u > 0) n += u;
    if (role === 'shortCall' && h.type === 'option' && h.option?.right === 'call' && u < 0) n += Math.abs(u);
    if (role === 'longPut' && h.type === 'option' && h.option?.right === 'put' && u > 0) n += u;
    if (role === 'shortPut' && h.type === 'option' && h.option?.right === 'put' && u < 0) n += Math.abs(u);
  }
  return n;
}

function distinctOptionRoles(rows) {
  const keys = new Set();
  for (const row of rows) {
    const h = row.h;
    if (h.type !== 'option' || !h.option) continue;
    const side = row.units > 0 ? 'L' : 'S';
    keys.add(`${h.option.expiry}|${h.option.right}|${h.option.strike}|${side}`);
  }
  return keys.size;
}

function sameExpiry(rows) {
  const ex = new Set();
  for (const row of rows) {
    if (row.h.type === 'option' && row.h.option?.expiry) ex.add(row.h.option.expiry);
  }
  return ex.size <= 1;
}

function strategyRoleSummary(rows) {
  return {
    longCall: sumRoleQty(rows, 'longCall'),
    shortCall: sumRoleQty(rows, 'shortCall'),
    longPut: sumRoleQty(rows, 'longPut'),
    shortPut: sumRoleQty(rows, 'shortPut'),
    stock: sumRoleQty(rows, 'stock'),
    optionRoles: distinctOptionRoles(rows),
    sameExpiry: sameExpiry(rows),
  };
}

export function inferStrategyFromLegRows(rows) {
  const s = strategyRoleSummary(rows);
  const { longCall, shortCall, longPut, shortPut, stock, optionRoles } = s;
  const optionsOnly = stock === 0;
  if (optionsOnly && longCall && shortPut && longPut && optionRoles >= 3) return 'MSL';
  if (optionsOnly && longCall && shortPut && !longPut) return 'SL';
  if (stock >= 100 && shortCall && longPut && !longCall && !shortPut) return 'Collar';
  if (stock >= 100 && shortCall && !longPut && !shortPut) return 'CC';
  if (optionsOnly && shortPut && !longCall && !longPut && !shortCall) return 'CSP';
  if (optionRoles >= 2 || (stock >= 100 && shortCall)) return 'Custom';
  return null;
}

function strategyFitError(strategy, rows) {
  const s = strategyRoleSummary(rows);
  if (strategy === 'MSL') {
    if (!s.longCall || !s.shortPut || !s.longPut) {
      return 'MSL needs a long call, a short put and a long put (same expiry).';
    }
    if (s.optionRoles < 3) return 'MSL needs three distinct option legs.';
    if (!s.sameExpiry) return 'MSL legs must share the same expiration.';
    return null;
  }
  if (strategy === 'SL') {
    if (s.longPut) return 'Long call + short put is SL. Add the long put as MSL or unselect it.';
    if (!s.longCall || !s.shortPut) return 'SL needs a long call and a short put.';
    return null;
  }
  if (strategy === 'CC') {
    if (s.stock < 100 || !s.shortCall) return 'Covered call needs long stock (100+ shares) and a short call.';
    return null;
  }
  if (strategy === 'CSP') {
    if (s.longCall || s.longPut || s.shortCall || s.stock) {
      return 'Cash-secured put is a short put only (no shares or other legs).';
    }
    if (!s.shortPut) return 'CSP needs a short put.';
    return null;
  }
  if (strategy === 'Collar') {
    if (s.stock < 100 || !s.longPut || !s.shortCall) {
      return 'Collar needs stock (100+ shares), a long put and a short call.';
    }
    return null;
  }
  if (strategy === 'Custom') {
    if (s.optionRoles === 1 && !s.stock) return 'Select at least two legs, or use the auto matcher.';
    return null;
  }
  return 'Invalid strategy.';
}

function matchedQtyForStrategy(strategy, s) {
  if (strategy === 'MSL') return Math.min(s.longCall, s.shortPut, s.longPut);
  if (strategy === 'SL') return Math.min(s.longCall, s.shortPut);
  if (strategy === 'CC') return Math.min(Math.floor(s.stock / 100), s.shortCall);
  if (strategy === 'Collar') return Math.min(Math.floor(s.stock / 100), s.shortCall, s.longPut);
  if (strategy === 'CSP') return s.shortPut;
  if (strategy === 'Custom') return null;
  return 0;
}

function takeQtyFromRoleRows(rows, role, wantAbs) {
  const slices = [];
  let left = wantAbs;
  const wantSign = role === 'longCall' || role === 'longPut' || role === 'stock' ? 1 : -1;
  if (role === 'stock') {
    for (const row of rows) {
      if (left <= 0) break;
      if (row.h.type !== 'stock' || row.units <= 0) continue;
      const take = Math.min(row.units, left);
      slices.push({ h: row.h, units: take });
      left -= take;
    }
    return slices;
  }
  for (const row of rows) {
    if (left <= 0) break;
    const h = row.h;
    if (h.type !== 'option' || !h.option) continue;
    const r = h.option.right;
    const match = (role === 'longCall' && r === 'call' && row.units > 0)
      || (role === 'shortCall' && r === 'call' && row.units < 0)
      || (role === 'longPut' && r === 'put' && row.units > 0)
      || (role === 'shortPut' && r === 'put' && row.units < 0);
    if (!match) continue;
    const avail = Math.abs(num(row.units) || 0);
    const take = Math.min(avail, left);
    slices.push({ h: row.h, units: wantSign * take });
    left -= take;
  }
  return slices;
}

function plannedLegEntriesFromRows(strategy, rows, holdingsMap) {
  const s = strategyRoleSummary(rows);
  const err = strategyFitError(strategy, rows);
  if (err) return { ok: false, error: err };
  const matched = matchedQtyForStrategy(strategy, s);
  if (strategy !== 'Custom' && (!matched || matched <= 0)) {
    return { ok: false, error: strategyFitError(strategy, rows) || 'Could not match contract counts.' };
  }
  const slices = [];
  if (strategy === 'MSL') {
    slices.push(...takeQtyFromRoleRows(rows, 'longCall', matched));
    slices.push(...takeQtyFromRoleRows(rows, 'shortPut', matched));
    slices.push(...takeQtyFromRoleRows(rows, 'longPut', matched));
  } else if (strategy === 'SL') {
    slices.push(...takeQtyFromRoleRows(rows, 'longCall', matched));
    slices.push(...takeQtyFromRoleRows(rows, 'shortPut', matched));
  } else if (strategy === 'CC') {
    slices.push(...takeQtyFromRoleRows(rows, 'stock', matched * 100));
    slices.push(...takeQtyFromRoleRows(rows, 'shortCall', matched));
  } else if (strategy === 'Collar') {
    slices.push(...takeQtyFromRoleRows(rows, 'stock', matched * 100));
    slices.push(...takeQtyFromRoleRows(rows, 'longPut', matched));
    slices.push(...takeQtyFromRoleRows(rows, 'shortCall', matched));
  } else if (strategy === 'CSP') {
    slices.push(...takeQtyFromRoleRows(rows, 'shortPut', matched));
  } else {
    for (const row of rows) {
      slices.push({ h: row.h, units: row.units });
    }
  }
  const legs = slices.map((sl) => ({
    id: sl.h.id,
    units: sl.units,
    fingerprint: legFingerprint(sl.h),
  }));
  const inferred = inferStrategyFromLegRows(rows);
  if (strategy !== 'Custom' && inferred && inferred !== strategy) {
    return {
      ok: false,
      error: `These legs fit ${inferred}, not ${strategy}. ${strategyFitError(strategy, rows) || ''}`.trim(),
      inferred,
    };
  }
  if (strategy === 'Custom' && inferred && inferred !== 'Custom') {
    return plannedLegEntriesFromRows(inferred, rows, holdingsMap);
  }
  return { ok: true, strategy, legs };
}

export function planManualGroupEntry(entry, holdingsMap) {
  const rows = legRowsFromEntries(entry.legs, holdingsMap);
  if (!rows.length) return { ok: false, error: 'No valid legs' };
  return plannedLegEntriesFromRows(entry.strategy, rows, holdingsMap);
}

export function planManualGroupForSelection(strategy, legEntries, holdingsMap) {
  const rows = legRowsFromEntries(legEntries, holdingsMap);
  if (!rows.length) return { ok: false, error: 'Select at least one leg.' };
  const inferred = inferStrategyFromLegRows(rows);
  if (!inferred && strategy !== 'Custom') {
    return { ok: false, error: 'A single leg is not a strategy — leave it ungrouped or add matching legs.' };
  }
  return plannedLegEntriesFromRows(strategy, rows, holdingsMap);
}

function detectBestMslPlan(symHoldings, holdingsMap) {
  const opts = (symHoldings || []).filter((h) => h.type === 'option' && h.option);
  const calls = opts.filter((h) => num(h.units) > 0 && h.option.right === 'call');
  const shortPuts = opts.filter((h) => num(h.units) < 0 && h.option.right === 'put');
  const longPuts = opts.filter((h) => num(h.units) > 0 && h.option.right === 'put');
  let best = null;
  for (const call of calls) {
    const expiry = call.option.expiry;
    for (const sp of shortPuts) {
      if (sp.option.expiry !== expiry) continue;
      for (const lp of longPuts) {
        if (lp.option.expiry !== expiry) continue;
        const n = Math.min(num(call.units), Math.abs(num(sp.units)), num(lp.units));
        if (!n || n <= 0) continue;
        const sold = num(sp.option.strike) || 0;
        const bought = num(lp.option.strike) || 0;
        const score = n * 1000 + (bought > sold ? 50 : 0);
        if (!best || score > best.score) best = { n, call, sp, lp, score };
      }
    }
  }
  if (!best) return null;
  const rows = [
    { id: best.call.id, h: best.call, units: best.n, fingerprint: legFingerprint(best.call) },
    { id: best.sp.id, h: best.sp, units: -best.n, fingerprint: legFingerprint(best.sp) },
    { id: best.lp.id, h: best.lp, units: best.n, fingerprint: legFingerprint(best.lp) },
  ];
  return plannedLegEntriesFromRows('MSL', rows, holdingsMap);
}

function repairSymbolManualGroups(symHoldings, legacyGroups, holdingsMap) {
  if (!legacyGroups.length) return [];
  const symbol = legacyGroups[0].symbol;
  const accountId = legacyGroups[0].accountId || null;
  const ids = new Set();
  for (const g of legacyGroups) {
    for (const la of g.legs || []) {
      if (la.id) ids.add(la.id);
      const h = resolveHoldingRow(la, holdingsMap);
      if (h?.id) ids.add(h.id);
    }
  }
  const mergedEntries = [];
  for (const h of symHoldings) {
    if (!ids.size || ids.has(h.id)) {
      mergedEntries.push({ id: h.id, units: num(h.units), fingerprint: legFingerprint(h) });
    }
  }
  if (!mergedEntries.length) return [];
  const wantMsl = legacyGroups.some((g) => g.strategy === 'MSL');
  if (wantMsl) {
    const msl = detectBestMslPlan(symHoldings, holdingsMap);
    if (msl?.ok && msl.legs?.length) {
      return [{
        id: legacyGroups[0].id,
        strategy: 'MSL',
        symbol,
        accountId,
        legs: msl.legs,
      }];
    }
  }
  const strategy = legacyGroups[legacyGroups.length - 1].strategy || 'Custom';
  const planned = planManualGroupForSelection(strategy, mergedEntries, holdingsMap);
  if (!planned.ok) return [];
  return [{
    id: legacyGroups[0].id,
    strategy: planned.strategy,
    symbol,
    accountId,
    legs: planned.legs,
  }];
}

/** Fix invalid / duplicate manual groups per symbol (self-heal saved overrides). */
export function repairManualGroupOverrides(overrides, holdings) {
  const reconciled = reconcileManualGroupLegIds(overrides, holdings);
  const holdingsMap = holdingsById(holdings);
  const bySym = new Map();
  for (const g of reconciled.manualGroups) {
    const k = symbolAccountKey(g.symbol, g.accountId);
    if (!bySym.has(k)) bySym.set(k, []);
    bySym.get(k).push(g);
  }
  const manualGroups = [];
  for (const [, legacyGroups] of bySym) {
    const symbol = legacyGroups[0].symbol;
    const accountId = legacyGroups[0].accountId;
    const k = symbolAccountKey(symbol, accountId);
    const symHoldings = (holdings || []).filter(
      (h) => symbolAccountKey(h.symbol, h.accountId) === k,
    );
    if (legacyGroups.length === 1) {
      const planned = planManualGroupEntry(legacyGroups[0], holdingsMap);
      if (planned.ok && planned.legs.length) {
        manualGroups.push({ ...legacyGroups[0], strategy: planned.strategy, legs: planned.legs });
        continue;
      }
    }
    manualGroups.push(...repairSymbolManualGroups(symHoldings, legacyGroups, holdingsMap));
  }
  return {
    manualGroups,
    dissolvedAutoKeys: reconciled.dissolvedAutoKeys,
  };
}

export function manualOverridesForSymbol(overrides, symbol, accountId) {
  const sym = String(symbol || '').toUpperCase();
  const acct = accountId || '';
  const norm = normalizeOverridesPayload(overrides || {});
  const hasManual = norm.manualGroups.some(
    (g) => String(g.symbol || '').toUpperCase() === sym && (g.accountId || '') === acct,
  );
  const dissolved = norm.dissolvedAutoKeys.filter((key) => {
    const parts = String(key).split('|');
    return parts[2] === sym && (parts[1] || '') === acct;
  });
  return { hasManual, dissolvedCount: dissolved.length };
}

export function clearManualOverridesForSymbol(overrides, symbol, accountId) {
  const sym = String(symbol || '').toUpperCase();
  const acct = accountId || '';
  const norm = normalizeOverridesPayload(overrides || {});
  return {
    manualGroups: norm.manualGroups.filter(
      (g) => !(String(g.symbol || '').toUpperCase() === sym && (g.accountId || '') === acct),
    ),
    dissolvedAutoKeys: norm.dissolvedAutoKeys.filter((key) => {
      const parts = String(key).split('|');
      return !(parts[2] === sym && (parts[1] || '') === acct);
    }),
  };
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
  const planned = planManualGroupEntry(entry, holdingsMap);
  if (!planned.ok) return { ok: false, error: planned.error };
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
  const norm = repairManualGroupOverrides(overrides, holdings);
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