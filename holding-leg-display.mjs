/**
 * Holdings grouped-card leg labels and strike ladder scaling (display only).
 */

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function fmtMoneyStrike(strike) {
  const n = num(strike);
  if (n == null) return '—';
  return `$${Number.isInteger(n) ? n : n.toFixed(2)}`;
}

function unitsOf(position, units) {
  if (units != null) return num(units);
  return num(position && position.units);
}

/**
 * @returns {{ role: string, detail: string, sortKey: number, markerKind: string|null, strike: number|null, right: string|null, long: boolean }}
 */
export function holdingLegRoleLabel(strategy, position, units, group = {}) {
  if (!position) {
    return { role: '', detail: '—', sortKey: 99, markerKind: null, strike: null, right: null, long: false };
  }
  const strat = strategy || group.strategy || 'Custom';

  if (position.type === 'stock') {
    return {
      role: 'Shares',
      detail: 'Shares',
      sortKey: 0,
      markerKind: null,
      strike: null,
      right: null,
      long: true,
    };
  }

  const opt = position.option || {};
  const right = opt.right;
  const strike = num(opt.strike);
  const u = unitsOf(position, units);
  const long = u != null && u > 0;
  const sideWord = long ? 'Long' : 'Short';
  const strikeTxt = fmtMoneyStrike(strike);
  const legName = right === 'call' ? 'call' : right === 'put' ? 'put' : 'option';

  let role = '';
  let markerKind = null;
  if (right === 'call' && long) {
    role = 'Upside';
    markerKind = 'long_call';
  } else if (right === 'put' && !long) {
    role = 'Income';
    markerKind = 'short_put';
  } else if (right === 'put' && long) {
    role = 'Protection';
    markerKind = 'long_put';
  } else if (right === 'call' && !long) {
    role = strat === 'Collar' ? 'Cap' : 'Income';
    markerKind = 'short_call';
  } else {
    role = sideWord;
  }

  const detail = role === sideWord
    ? `${sideWord} ${strikeTxt} ${legName}`
    : `${role} · ${sideWord} ${strikeTxt} ${legName}`;

  let sortKey = 50;
  if (role === 'Upside') sortKey = 10;
  else if (role === 'Income' && right === 'put') sortKey = 20;
  else if (role === 'Protection') sortKey = 30;
  else if (role === 'Cap') sortKey = 35;
  else if (role === 'Income' && right === 'call') sortKey = 40;

  return { role, detail, sortKey, markerKind, strike, right, long };
}

export function legExpiryExtra(legExpiry, cardExpiry) {
  if (!legExpiry) return '';
  if (cardExpiry && legExpiry === cardExpiry) return '';
  return ` · ${legExpiry}`;
}

export function strikeLadderPadding(min, max) {
  const lo = num(min);
  const hi = num(max);
  if (lo == null || hi == null) return { min: 0, max: 1 };
  const span = hi - lo;
  const pad = span > 0 ? span * 0.08 : Math.max(Math.abs(lo) * 0.05, 5);
  return { min: lo - pad, max: hi + pad };
}

export function strikeLadderPct(strike, domainMin, domainMax) {
  const k = num(strike);
  const lo = num(domainMin);
  const hi = num(domainMax);
  if (k == null || lo == null || hi == null) return 50;
  if (hi <= lo) return 50;
  const raw = ((k - lo) / (hi - lo)) * 100;
  return Math.min(100, Math.max(0, raw));
}

/**
 * Display-only breakeven for the strike ladder tick (not used by health/Laura).
 */
export function estimateLadderBreakeven(group) {
  if (!group) return null;
  const strat = group.strategy;
  const optLeg = (group.legs || []).find((l) => l.position && l.position.type === 'option');
  const contracts = optLeg ? num(optLeg.qty) : null;
  const mult = contracts != null ? contracts * 100 : null;
  const net = num(group.netCost);
  const netPerShare = net != null && mult ? net / mult : null;

  if (strat === 'SL' || strat === 'MSL') {
    const k = num(group.callStrike);
    if (k == null || netPerShare == null) return null;
    return k + Math.max(netPerShare, 0);
  }
  if (strat === 'CC' || strat === 'Collar') {
    const callK = num(group.callStrike);
    if (callK == null) return null;
    for (const leg of group.legs || []) {
      const p = leg.position || {};
      if (p.type === 'option' && p.option && p.option.right === 'call' && unitsOf(p, leg.units) < 0) {
        const credit = num(p.avgCost);
        if (credit == null) return null;
        return callK + Math.abs(credit);
      }
    }
    return null;
  }
  if (strat === 'CSP') {
    const k = num(group.strike);
    const leg = (group.legs || [])[0];
    const credit = leg && leg.position ? num(leg.position.avgCost) : null;
    if (k == null || credit == null) return null;
    return k - Math.abs(credit);
  }
  return null;
}

/**
 * @param {object} group
 * @param {number|null} spot
 * @param {number|null} breakeven
 */
export function collectStrikeLadderPoints(group, spot, breakeven) {
  const markers = [];
  for (const leg of group.legs || []) {
    const pos = leg.position || {};
    const info = holdingLegRoleLabel(group.strategy, pos, leg.units, group);
    if (info.strike != null && info.markerKind) {
      markers.push({
        kind: info.markerKind,
        strike: info.strike,
        label: fmtMoneyStrike(info.strike),
      });
    }
  }
  const s = num(spot);
  if (s != null) markers.push({ kind: 'spot', strike: s, label: 'Spot' });
  const be = num(breakeven);
  if (be != null) markers.push({ kind: 'breakeven', strike: be, label: 'BE' });

  const strikes = markers.map((m) => m.strike).filter((x) => x != null);
  if (!strikes.length) return { markers: [], domain: null };

  const min = Math.min(...strikes);
  const max = Math.max(...strikes);
  return { markers, domain: strikeLadderPadding(min, max) };
}

export function sortGroupLegsForDisplay(strategy, legs) {
  const strat = strategy || 'Custom';
  return (legs || []).slice().sort((a, b) => {
    const pa = holdingLegRoleLabel(strat, a.position, a.units, { strategy: strat });
    const pb = holdingLegRoleLabel(strat, b.position, b.units, { strategy: strat });
    if (pa.sortKey !== pb.sortKey) return pa.sortKey - pb.sortKey;
    return (pa.strike || 0) - (pb.strike || 0);
  });
}