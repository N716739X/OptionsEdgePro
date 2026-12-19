/**
 * Group normalized brokerage holdings into Laura strategy shapes.
 *
 * MSL definition (matches app MSL tab / buildMslYourTradeText):
 *   BUY deep-ITM call + SELL put + BUY lower-strike put (bull put spread wing), same expiry, equal contract counts.
 *
 * SL (Synthetic Long): long call + short put, same expiry, equal counts (any strikes; prefer same-strike, then nearest).
 *
 * Collar: long stock (≥100 shares per option contract) + long put + short call, same option expiry.
 *
 * CC: long stock + short call (no long put paired on that expiry).
 *
 * CSP: short put alone (single-leg label).
 */

export function positionSide(units) {
  if (units == null || units === 0) return null;
  return units > 0 ? 'long' : 'short';
}

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function absUnits(u) {
  return Math.abs(num(u) || 0);
}

function legKey(h) {
  return h.id || [
    h.accountId, h.symbol, h.type,
    h.option && h.option.expiry,
    h.option && h.option.strike,
    h.option && h.option.right,
  ].join('|');
}

/** @param {object[]} holdings */
function bucketByAccountSymbol(holdings) {
  const map = new Map();
  for (const h of holdings) {
    if (!h || !h.symbol) continue;
    const key = `${h.accountId || ''}\t${h.symbol}`;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push({
      ...h,
      remaining: num(h.units) || 0,
    });
  }
  return map;
}

function allocCost(leg, matchedUnits) {
  const u = num(leg.units);
  const c = num(leg.avgCost);
  if (c == null || u == null || u === 0) return null;
  return c * (matchedUnits / u);
}

function pushGroup(groups, strategy, symbol, accountId, legs, meta) {
  let netCost = 0;
  let hasCost = false;
  for (const { leg, units } of legs) {
    const part = allocCost(leg, units);
    if (part != null) {
      netCost += part;
      hasCost = true;
    }
  }
  groups.push({
    strategy,
    symbol,
    accountId: accountId || null,
    legs: legs.map(({ leg, units }) => ({
      id: leg.id,
      position: leg,
      units,
      qty: Math.abs(units),
      side: positionSide(units),
    })),
    netCost: hasCost ? netCost : null,
    ...meta,
  });
}

function consume(pool, leg, delta) {
  const i = pool.findIndex((p) => legKey(p) === legKey(leg));
  if (i < 0) return 0;
  const row = pool[i];
  const take = Math.min(absUnits(row.remaining), absUnits(delta));
  if (take <= 0) return 0;
  const sign = row.remaining > 0 ? 1 : -1;
  row.remaining -= sign * take;
  return take;
}

function optionsRemaining(pool) {
  return pool.filter((p) => p.type === 'option' && p.remaining !== 0);
}

function stockRemaining(pool) {
  return pool.filter((p) => p.type === 'stock' && p.remaining > 0);
}

function slPairRank(sameStrike, distance, n) {
  return { sameStrike: sameStrike ? 0 : 1, distance, n: -(n || 0) };
}

function betterSlRank(a, b) {
  if (a.sameStrike !== b.sameStrike) return a.sameStrike < b.sameStrike;
  if (a.distance !== b.distance) return a.distance < b.distance;
  return a.n < b.n;
}

function matchSl(pool, requireSameStrike = false) {
  const opts = optionsRemaining(pool);
  const calls = opts.filter((p) => p.remaining > 0 && p.option && p.option.right === 'call');
  const shortPuts = opts.filter((p) => p.remaining < 0 && p.option && p.option.right === 'put');
  let best = null;
  let bestRank = null;
  for (const call of calls) {
    const expiry = call.option.expiry;
    const callStrike = num(call.option.strike);
    if (callStrike == null) continue;
    for (const put of shortPuts) {
      if (put.option.expiry !== expiry) continue;
      const putStrike = num(put.option.strike);
      if (putStrike == null) continue;
      const sameStrike = callStrike === putStrike;
      if (requireSameStrike && !sameStrike) continue;
      const n = Math.min(call.remaining, absUnits(put.remaining));
      if (n <= 0) continue;
      const rank = slPairRank(sameStrike, Math.abs(callStrike - putStrike), n);
      if (!bestRank || betterSlRank(rank, bestRank)) {
        bestRank = rank;
        best = {
          call,
          put,
          n,
          expiry,
          callStrike,
          putStrike,
          strike: putStrike,
          sameStrike,
        };
      }
    }
  }
  return best;
}

function matchMsl(pool) {
  const opts = optionsRemaining(pool);
  const calls = opts.filter((p) => p.remaining > 0 && p.option && p.option.right === 'call');
  const shortPuts = opts.filter((p) => p.remaining < 0 && p.option && p.option.right === 'put');
  const longPuts = opts.filter((p) => p.remaining > 0 && p.option && p.option.right === 'put');

  let best = null;
  for (const call of calls) {
    const expiry = call.option.expiry;
    for (const sp of shortPuts) {
      if (sp.option.expiry !== expiry) continue;
      const soldStrike = num(sp.option.strike);
      if (soldStrike == null) continue;
      for (const bp of longPuts) {
        if (bp.option.expiry !== expiry) continue;
        const boughtStrike = num(bp.option.strike);
        if (boughtStrike == null || boughtStrike >= soldStrike) continue;
        const n = Math.min(call.remaining, absUnits(sp.remaining), bp.remaining);
        if (n <= 0) continue;
        if (!best || n > best.n) best = { call, sp, bp, n, expiry, callStrike: num(call.option.strike), soldStrike, boughtStrike };
      }
    }
  }
  return best;
}

function matchCollar(pool) {
  const stocks = stockRemaining(pool);
  const opts = optionsRemaining(pool);
  let best = null;
  for (const stk of stocks) {
    const shares = stk.remaining;
    if (shares < 100) continue;
    for (const sp of opts.filter((p) => p.remaining < 0 && p.option && p.option.right === 'call')) {
      const expiry = sp.option.expiry;
      const callsAvail = absUnits(sp.remaining);
      for (const lp of opts.filter((p) => p.remaining > 0 && p.option && p.option.right === 'put' && p.option.expiry === expiry)) {
        const contracts = Math.min(Math.floor(shares / 100), callsAvail, lp.remaining);
        if (contracts <= 0) continue;
        if (!best || contracts > best.contracts) {
          best = {
            stk,
            sp,
            lp,
            contracts,
            expiry,
            callStrike: num(sp.option.strike),
            putStrike: num(lp.option.strike),
          };
        }
      }
    }
  }
  return best;
}

function matchCc(pool) {
  const stocks = stockRemaining(pool);
  const opts = optionsRemaining(pool);
  let best = null;
  for (const stk of stocks) {
    const shares = stk.remaining;
    if (shares < 100) continue;
    for (const sp of opts.filter((p) => p.remaining < 0 && p.option && p.option.right === 'call')) {
      const contracts = Math.min(Math.floor(shares / 100), absUnits(sp.remaining));
      if (contracts <= 0) continue;
      if (!best || contracts > best.contracts) {
        best = {
          stk,
          sp,
          contracts,
          expiry: sp.option.expiry,
          callStrike: num(sp.option.strike),
        };
      }
    }
  }
  return best;
}

function matchCsp(pool) {
  const opts = optionsRemaining(pool);
  for (const p of opts) {
    if (p.remaining < 0 && p.option && p.option.right === 'put') {
      const n = absUnits(p.remaining);
      if (n > 0) {
        return {
          put: p,
          n,
          expiry: p.option.expiry,
          strike: num(p.option.strike),
        };
      }
    }
  }
  return null;
}

/**
 * @param {object[]} holdings - normalized rows from snaptrade-holdings
 * @returns {{ groups: object[], ungrouped: object[] }}
 */
export function groupHoldingsByStrategy(holdings) {
  const groups = [];
  const ungrouped = [];
  const buckets = bucketByAccountSymbol(holdings || []);

  for (const [key, rawPool] of buckets) {
    const [accountId, symbol] = key.split('\t');
    const pool = rawPool.map((p) => ({ ...p, remaining: num(p.units) || 0 }));

    // Same-strike SL first (PLTR 140c/140p + extra 115p → SL + puts), then MSL triples, then rolled cross-strike SL.
    for (;;) {
      const slSame = matchSl(pool, true);
      if (slSame) {
        const legs = [
          { leg: slSame.call, units: slSame.n },
          { leg: slSame.put, units: -slSame.n },
        ];
        consume(pool, slSame.call, slSame.n);
        consume(pool, slSame.put, -slSame.n);
        pushGroup(groups, 'SL', symbol, accountId, legs, {
          expiry: slSame.expiry,
          strike: slSame.strike,
          callStrike: slSame.callStrike,
          putStrike: slSame.putStrike,
          sameStrike: slSame.sameStrike,
        });
        continue;
      }
      const msl = matchMsl(pool);
      if (msl) {
        const legs = [
          { leg: msl.call, units: msl.n },
          { leg: msl.sp, units: -msl.n },
          { leg: msl.bp, units: msl.n },
        ];
        for (const { leg, units } of legs) consume(pool, leg, units);
        pushGroup(groups, 'MSL', symbol, accountId, legs, {
          expiry: msl.expiry,
          callStrike: msl.callStrike,
          soldPutStrike: msl.soldStrike,
          boughtPutStrike: msl.boughtStrike,
        });
        continue;
      }
      const sl = matchSl(pool, false);
      if (sl) {
        const legs = [
          { leg: sl.call, units: sl.n },
          { leg: sl.put, units: -sl.n },
        ];
        consume(pool, sl.call, sl.n);
        consume(pool, sl.put, -sl.n);
        pushGroup(groups, 'SL', symbol, accountId, legs, {
          expiry: sl.expiry,
          strike: sl.strike,
          callStrike: sl.callStrike,
          putStrike: sl.putStrike,
          sameStrike: sl.sameStrike,
        });
        continue;
      }
      const collar = matchCollar(pool);
      if (collar) {
        const stockUnits = collar.contracts * 100;
        const legs = [
          { leg: collar.stk, units: stockUnits },
          { leg: collar.lp, units: collar.contracts },
          { leg: collar.sp, units: -collar.contracts },
        ];
        consume(pool, collar.stk, stockUnits);
        consume(pool, collar.lp, collar.contracts);
        consume(pool, collar.sp, -collar.contracts);
        pushGroup(groups, 'Collar', symbol, accountId, legs, {
          expiry: collar.expiry,
          callStrike: collar.callStrike,
          putStrike: collar.putStrike,
        });
        continue;
      }
      const cc = matchCc(pool);
      if (cc) {
        const stockUnits = cc.contracts * 100;
        const legs = [
          { leg: cc.stk, units: stockUnits },
          { leg: cc.sp, units: -cc.contracts },
        ];
        consume(pool, cc.stk, stockUnits);
        consume(pool, cc.sp, -cc.contracts);
        pushGroup(groups, 'CC', symbol, accountId, legs, {
          expiry: cc.expiry,
          callStrike: cc.callStrike,
        });
        continue;
      }
      const csp = matchCsp(pool);
      if (csp) {
        const legs = [{ leg: csp.put, units: -csp.n }];
        consume(pool, csp.put, -csp.n);
        pushGroup(groups, 'CSP', symbol, accountId, legs, {
          expiry: csp.expiry,
          strike: csp.strike,
        });
        continue;
      }
      break;
    }

    for (const p of pool) {
      if (p.remaining === 0) continue;
      ungrouped.push({
        ...p,
        units: p.remaining,
        qty: Math.abs(p.remaining),
        side: positionSide(p.remaining),
      });
    }
  }

  return { groups, ungrouped };
}