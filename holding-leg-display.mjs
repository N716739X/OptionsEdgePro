/**
 * Holdings grouped-card leg labels and strike ladder scaling (display only).
 */

function num(v) {
  if (v == null || v === '') return null;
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

function groupOptionContractQty(group) {
  for (const leg of group.legs || []) {
    if (leg.position && leg.position.type === 'option' && leg.qty != null) {
      return num(leg.qty);
    }
  }
  return null;
}

/** SnapTrade avgCost on short options is premium per share received. */
function shortPremiumPerShare(group, right) {
  for (const leg of group.legs || []) {
    const p = leg.position || {};
    if (p.type === 'option' && p.option && p.option.right === right && unitsOf(p, leg.units) < 0) {
      const c = num(p.avgCost);
      if (c != null) return Math.abs(c);
    }
  }
  return null;
}

function stockBasisPerShare(group) {
  for (const leg of group.legs || []) {
    const p = leg.position || {};
    if (p.type === 'stock' && unitsOf(p, leg.units) > 0) {
      const b = num(p.avgCost);
      if (b != null) return b;
    }
  }
  return null;
}

function cspCreditPerShare(group) {
  const prem = shortPremiumPerShare(group, 'put');
  if (prem != null) return prem;
  const net = num(group.netCost);
  const q = groupOptionContractQty(group) || 1;
  if (net == null) return null;
  if (Math.abs(net) < 100) return Math.abs(net);
  return Math.abs(net) / (q * 100);
}

function validSpot(n) {
  const x = num(n);
  return x != null && x > 0;
}

function longCallStrikeFromGroup(group) {
  const k = num(group && group.callStrike);
  if (k != null) return k;
  for (const leg of (group && group.legs) || []) {
    const p = leg.position || {};
    if (p.type === 'option' && p.option && p.option.right === 'call' && unitsOf(p, leg.units) > 0) {
      const s = num(p.option.strike);
      if (s != null) return s;
    }
  }
  return null;
}

/**
 * Signed premium net per share from option legs (debit +, credit −).
 * @returns {{ perShare: number, contracts: number }|null}
 */
export function signedOptionNetPerShare(group) {
  let net = 0;
  let hasAny = false;
  let missingCost = false;
  let contracts = null;
  for (const leg of (group && group.legs) || []) {
    const p = leg.position || {};
    if (p.type !== 'option') continue;
    const c = num(p.avgCost);
    const u = unitsOf(p, leg.units);
    if (u == null || u === 0) continue;
    if (c == null) {
      missingCost = true;
      continue;
    }
    contracts = Math.abs(u);
    hasAny = true;
    if (u > 0) net += Math.abs(c);
    else net -= Math.abs(c);
  }
  if (!hasAny || missingCost || contracts == null) return null;
  return { perShare: net, contracts };
}

/** Plain-English net basis line for card header (per share). */
export function formatGroupNetBasisLine(group) {
  const signed = signedOptionNetPerShare(group);
  if (signed != null) {
    const n = signed.perShare;
    const tag = n >= 0 ? 'debit' : 'credit';
    const abs = Math.abs(n);
    const disp = Number.isInteger(abs) ? String(abs) : abs.toFixed(2);
    return `$${disp}/sh net ${tag}`;
  }
  const nc = num(group && group.netCost);
  if (nc == null) return '—';
  return `$${Number(nc).toFixed(2)} net basis (legacy)`;
}

export function ladderLabelAlignClass(pct) {
  const p = num(pct);
  if (p == null) return 'is-align-center';
  if (p < 12) return 'is-align-left';
  if (p > 88) return 'is-align-right';
  return 'is-align-center';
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

function intrinsicPerShare(right, strike, S) {
  const K = num(strike);
  if (K == null || S == null) return 0;
  if (right === 'call') return Math.max(S - K, 0);
  return Math.max(K - S, 0);
}

/** Per-share expiration P&L for one leg (options: contracts via units; stock: shares). */
function legExpirationPnlPerShare(position, units, S, group) {
  const p = position || {};
  const u = unitsOf(p, units);
  if (u == null || u === 0) return { pnl: 0, ok: true };
  if (p.type === 'stock') {
    const c = num(p.avgCost);
    if (c == null) return { pnl: null, ok: false };
    // Options on the ladder are per contract (1 = 100 sh); stock avgCost is per share.
    const sharesPerContract = 100;
    return { pnl: (u / sharesPerContract) * (S - c), ok: true };
  }
  if (p.type === 'option' && p.option) {
    let c = num(p.avgCost);
    const K = num(p.option.strike);
    if (c == null && group && group.strategy === 'CSP' && p.option.right === 'put' && u < 0) {
      c = cspCreditPerShare(group);
    }
    if (c == null || K == null) return { pnl: null, ok: false };
    const I = intrinsicPerShare(p.option.right, K, S);
    return { pnl: u * (I - c), ok: true };
  }
  return { pnl: 0, ok: true };
}

/**
 * Total expiration P&L per synthetic share (option legs in contract units; stock in shares).
 */
export function groupExpirationPnlPerShare(group, S) {
  if (S == null || !Number.isFinite(S) || S < 0) return null;
  let total = 0;
  for (const leg of (group && group.legs) || []) {
    const part = legExpirationPnlPerShare(leg.position, leg.units, S, group);
    if (!part.ok || part.pnl == null) return null;
    total += part.pnl;
  }
  return total;
}

function collectExpirationPnlKnots(group) {
  const knots = new Set([0]);
  let maxStrike = 0;
  for (const leg of (group && group.legs) || []) {
    const p = leg.position || {};
    if (p.type === 'option' && p.option) {
      const K = num(p.option.strike);
      if (K != null) {
        knots.add(K);
        if (K > maxStrike) maxStrike = K;
      }
    }
  }
  const hi = Math.max(maxStrike * 10 + 1000, 1000);
  knots.add(hi);
  return [...knots].sort((a, b) => a - b);
}

/** All segment-contained roots where P&L crosses zero. */
export function findExpirationBreakevenRoots(group) {
  const knots = collectExpirationPnlKnots(group);
  const roots = [];
  for (let i = 0; i < knots.length - 1; i++) {
    const lo = knots[i];
    const hi = knots[i + 1];
    const pLo = groupExpirationPnlPerShare(group, lo);
    const pHi = groupExpirationPnlPerShare(group, hi);
    if (pLo == null || pHi == null) return null;
    if (pLo === 0) roots.push(lo);
    if (pHi === 0) roots.push(hi);
    if (pLo * pHi < 0) {
      const root = lo + ((0 - pLo) * (hi - lo)) / (pHi - pLo);
      if (root >= lo && root <= hi) roots.push(root);
    }
  }
  const uniq = [];
  roots.sort((a, b) => a - b);
  for (const r of roots) {
    if (!uniq.length || Math.abs(r - uniq[uniq.length - 1]) > 0.005) uniq.push(r);
  }
  return uniq;
}

export function pickDisplayExpirationBreakeven(group, roots, spot) {
  if (roots == null || !roots.length) return null;
  const valid = roots.filter((r) => r >= 0 && Number.isFinite(r));
  if (!valid.length) return null;
  const s = validSpot(spot) ? Number(spot) : null;

  const signed = (root) => {
    const eps = 0.05;
    const below = groupExpirationPnlPerShare(group, Math.max(0, root - eps));
    const above = groupExpirationPnlPerShare(group, root + eps);
    if (below == null || above == null) return 0;
    if (below < 0 && above > 0) return 1;
    if (below > 0 && above < 0) return -1;
    return 0;
  };

  const upward = valid.filter((r) => signed(r) > 0);
  if (s != null && upward.length) {
    const above = upward.filter((r) => r >= s - 0.01);
    if (above.length) return above[0];
    return upward[upward.length - 1];
  }
  if (upward.length) return upward[0];
  return valid[0];
}

/**
 * Display-only expiration breakeven for the strike ladder (not health/Laura).
 */
export function estimateLadderBreakeven(group, spot) {
  if (!group) return null;
  const roots = findExpirationBreakevenRoots(group);
  if (roots == null) return null;
  return pickDisplayExpirationBreakeven(group, roots, spot);
}

export function ladderBreakevenLineLabel(strike) {
  const px = fmtMoneyStrike(strike);
  return `BE ${px}`;
}

export function ladderMarkerTooltip(marker) {
  const k = num(marker && marker.strike);
  const px = fmtMoneyStrike(k);
  const kind = marker && marker.kind;
  if (kind === 'breakeven') {
    return 'Breakeven: stock price where this position starts losing money at expiration';
  }
  if (kind === 'spot') return `Current price ${px}`;
  if (kind === 'long_call') return `Long ${px} call`;
  if (kind === 'short_call') return `Short ${px} call`;
  if (kind === 'long_put') return `Long ${px} put`;
  if (kind === 'short_put') return `Short ${px} put`;
  if (marker && marker.tooltip) return marker.tooltip;
  return px;
}

const LADDER_LEGEND_ORDER = [
  { kinds: ['long_call', 'short_call'], key: 'call', text: 'Call', swatch: 'is-legend-call' },
  { kinds: ['short_put'], key: 'short_put', text: 'Short put', swatch: 'is-legend-short-put' },
  { kinds: ['long_put'], key: 'long_put', text: 'Long put', swatch: 'is-legend-long-put' },
  { kinds: ['spot'], key: 'price', text: 'Price', swatch: 'is-legend-price' },
  { kinds: ['breakeven'], key: 'breakeven', text: 'Breakeven', swatch: 'is-legend-breakeven' },
];

export function ladderLegendForMarkers(markers) {
  const kinds = new Set((markers || []).map((m) => m.kind));
  const out = [];
  for (const row of LADDER_LEGEND_ORDER) {
    if (row.kinds.some((k) => kinds.has(k))) out.push({ key: row.key, text: row.text, swatch: row.swatch });
  }
  return out;
}

export function resolveLadderLabelOverlaps(markers, domainMin, domainMax, thresholdPct = 5) {
  const enriched = (markers || []).map((m) => ({
    ...m,
    pct: strikeLadderPct(m.strike, domainMin, domainMax),
  }));
  const spots = enriched
    .filter((m) => m.kind === 'spot')
    .map((m) => ({ ...m, labelRow: -1, labelStack: 0 }));
  const rest = enriched.filter((m) => m.kind !== 'spot').sort((a, b) => a.pct - b.pct);
  const placed = [];
  for (const m of rest) {
    let row = 0;
    for (;;) {
      const clash = placed.some(
        (p) => p.labelRow === row && Math.abs(p.pct - m.pct) < thresholdPct,
      );
      if (!clash) break;
      row += 1;
    }
    placed.push({ ...m, labelRow: row, labelStack: row });
  }
  return [...spots, ...placed];
}

export function buildStrikeLadderLayout(group, spot) {
  const be = estimateLadderBreakeven(group, spot);
  const pack = collectStrikeLadderPoints(group, spot, be);
  if (!pack.domain || !(pack.markers || []).length) return null;
  const dom = pack.domain;
  const raw = pack.markers.map((m) => {
    const tooltip = ladderMarkerTooltip(m);
    let lineLabel = m.label;
    if (m.kind === 'breakeven') lineLabel = ladderBreakevenLineLabel(m.strike);
    else if (m.kind === 'spot') lineLabel = fmtMoneyStrike(m.strike);
    const pct = strikeLadderPct(m.strike, dom.min, dom.max);
    return { ...m, tooltip, lineLabel, alignClass: ladderLabelAlignClass(pct) };
  });
  const markers = resolveLadderLabelOverlaps(raw, dom.min, dom.max);
  markers.forEach((m) => {
    if (m.alignClass == null) m.alignClass = ladderLabelAlignClass(m.pct);
  });
  return { domain: dom, markers, legend: ladderLegendForMarkers(raw) };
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
  if (validSpot(spot)) markers.push({ kind: 'spot', strike: Number(spot), label: fmtMoneyStrike(spot) });
  const be = num(breakeven);
  if (be != null) {
    markers.push({
      kind: 'breakeven',
      strike: be,
      label: ladderBreakevenLineLabel(be),
    });
  }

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