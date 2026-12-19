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

/**
 * Display-only breakeven for the strike ladder tick (not used by health/Laura).
 */
export function estimateLadderBreakeven(group) {
  if (!group) return null;
  const strat = group.strategy;

  if (strat === 'SL' || strat === 'MSL') {
    const k = longCallStrikeFromGroup(group);
    const signed = signedOptionNetPerShare(group);
    if (k == null || signed == null) return null;
    return k + signed.perShare;
  }
  if (strat === 'CC') {
    const basis = stockBasisPerShare(group);
    const credit = shortPremiumPerShare(group, 'call');
    if (basis == null || credit == null) return null;
    return basis - credit;
  }
  if (strat === 'CSP') {
    const k = num(group.strike);
    const credit = cspCreditPerShare(group);
    if (k == null || credit == null) return null;
    return k - credit;
  }
  if (strat === 'Collar') {
    const basis = stockBasisPerShare(group);
    const callCredit = shortPremiumPerShare(group, 'call');
    const putDebit = (() => {
      for (const leg of group.legs || []) {
        const p = leg.position || {};
        if (p.type === 'option' && p.option && p.option.right === 'put' && unitsOf(p, leg.units) > 0) {
          const c = num(p.avgCost);
          if (c != null) return Math.abs(c);
        }
      }
      return null;
    })();
    if (basis == null) return null;
    const netCredit = (callCredit || 0) - (putDebit || 0);
    return basis - netCredit;
  }
  return null;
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

export function resolveLadderLabelOverlaps(markers, domainMin, domainMax, thresholdPct = 8) {
  const enriched = (markers || []).map((m) => ({
    ...m,
    pct: strikeLadderPct(m.strike, domainMin, domainMax),
    labelStack: 0,
  }));
  enriched.sort((a, b) => a.pct - b.pct);
  for (let i = 1; i < enriched.length; i++) {
    for (let j = 0; j < i; j++) {
      if (Math.abs(enriched[i].pct - enriched[j].pct) < thresholdPct) {
        enriched[i].labelStack = Math.max(enriched[i].labelStack, enriched[j].labelStack + 1);
      }
    }
  }
  return enriched;
}

export function buildStrikeLadderLayout(group, spot) {
  const be = estimateLadderBreakeven(group);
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