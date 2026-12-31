/**
 * Laura (Options Goddess) support/resistance: 4H extended-hours pivots, daily 200 SMA
 * and 50/100 EMAs, old resistance→support / old support→resistance, nearest levels with confluence.
 *
 * 4H swing pivots use wing = {@link PIVOT_WING_4H} bars on each side (~12h of context per side).
 */

import { nyDateParts, nyLocalToUtcMs, MR_4H_CLOSES_ET } from './mr-4h-schedule.mjs';

/** Bars on each side of a 4H swing pivot (3–5 sensible; we use 3). */
export const PIVOT_WING_4H = 3;

const MERGE_PCT = 0.0075;
const TRIVIAL_PCT = 0.003;

export function sortCandleArrays(raw) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.c)) return null;
  if (raw.s === 'error' || raw.s === 'no_data') return null;
  let h = Array.isArray(raw.h) ? raw.h.map(Number) : [];
  let l = Array.isArray(raw.l) ? raw.l.map(Number) : [];
  let c = raw.c.map(Number);
  let t = Array.isArray(raw.t) ? raw.t.map(Number) : null;
  if (t && t.length === c.length && h.length === c.length && l.length === c.length) {
    const idx = c.map((_, i) => i).sort((a, b) => t[a] - t[b]);
    h = idx.map((i) => h[i]);
    l = idx.map((i) => l[i]);
    c = idx.map((i) => c[i]);
    t = idx.map((i) => t[i]);
  }
  if (!c.length || h.length !== c.length || l.length !== c.length) return null;
  return { t, h, l, c };
}

/** Last value of the daily EMA(period) over closes (standard smoothing α = 2/(period+1)). */
export function emaFromCloses(closes, period) {
  const p = Number(period);
  if (!Array.isArray(closes) || closes.length < p || !Number.isFinite(p) || p < 1) return NaN;
  const k = 2 / (p + 1);
  let sum = 0;
  for (let i = 0; i < p; i++) {
    if (!Number.isFinite(closes[i])) return NaN;
    sum += closes[i];
  }
  let ema = sum / p;
  for (let i = p; i < closes.length; i++) {
    if (!Number.isFinite(closes[i])) return NaN;
    ema = closes[i] * k + ema * (1 - k);
  }
  return ema;
}

export function findPivots(values, wing, mode) {
  const wingN = Math.max(1, Number(wing) || 1);
  const out = [];
  if (!Array.isArray(values) || values.length < wingN * 2 + 1) return out;
  for (let i = wingN; i < values.length - wingN; i++) {
    const v = Number(values[i]);
    if (!Number.isFinite(v)) continue;
    let ok = true;
    for (let k = 1; k <= wingN; k++) {
      const left = Number(values[i - k]);
      const right = Number(values[i + k]);
      if (!Number.isFinite(left) || !Number.isFinite(right)) {
        ok = false;
        break;
      }
      if (mode === 'low') {
        if (!(v < left && v < right)) ok = false;
      } else if (!(v > left && v > right)) ok = false;
    }
    if (ok) out.push({ idx: i, value: v });
  }
  return out;
}

/** Map 1H bar close (ms) to the ET 4H bucket close timestamp used in mr-4h-schedule. */
export function oneHourBarToFourHourCloseMs(barCloseMs) {
  const p = nyDateParts(barCloseMs);
  const h = p.h;
  let closeHour = MR_4H_CLOSES_ET[MR_4H_CLOSES_ET.length - 1];
  if (h > 4 && h <= 8) closeHour = 8;
  else if (h > 8 && h <= 12) closeHour = 12;
  else if (h > 12 && h <= 16) closeHour = 16;
  else if (h > 16 && h <= 20) closeHour = 20;
  else {
    // Overnight / pre-04:00 → 08:00 ET same calendar day (extended-hours session)
    closeHour = 8;
  }
  return nyLocalToUtcMs(p.y, p.m, p.d, closeHour, 0);
}

/**
 * Aggregate sorted 1H OHLC (bar times as opens, +1h close) into 4H bars by ET schedule buckets.
 */
export function aggregate1hTo4h(candles) {
  const sorted = sortCandleArrays(candles);
  if (!sorted) return null;
  const { t, h, l, c } = sorted;
  const buckets = new Map();
  for (let i = 0; i < c.length; i++) {
    const openMs = t && Number.isFinite(t[i]) ? Number(t[i]) * (t[i] > 1e12 ? 1 : 1000) : null;
    const closeMs = openMs != null ? openMs + 3600000 : null;
    if (closeMs == null) continue;
    const bucketKey = oneHourBarToFourHourCloseMs(closeMs);
    let b = buckets.get(bucketKey);
    if (!b) {
      b = { closeMs: bucketKey, open: c[i], high: h[i], low: l[i], close: c[i] };
      buckets.set(bucketKey, b);
    } else {
      b.high = Math.max(b.high, h[i]);
      b.low = Math.min(b.low, l[i]);
      b.close = c[i];
    }
  }
  const keys = [...buckets.keys()].sort((a, b) => a - b);
  return {
    t: keys.map((k) => Math.floor(k / 1000)),
    h: keys.map((k) => buckets.get(k).high),
    l: keys.map((k) => buckets.get(k).low),
    c: keys.map((k) => buckets.get(k).close),
  };
}

function addCandidate(list, level, label, price) {
  const v = Number(level);
  if (!Number.isFinite(v) || !Number.isFinite(price)) return;
  if (Math.abs(v - price) / price < TRIVIAL_PCT) return;
  list.push({ level: v, sources: [label] });
}

export function mergeCandidateList(candidates) {
  if (!candidates.length) return [];
  const sorted = candidates.slice().sort((a, b) => a.level - b.level);
  const merged = [];
  for (const cand of sorted) {
    let placed = false;
    for (const zone of merged) {
      const mid = zone.level;
      if (Math.abs(cand.level - mid) / mid <= MERGE_PCT) {
        zone._levels = zone._levels || [zone.level];
        zone._levels.push(cand.level);
        zone.level = zone._levels.reduce((a, b) => a + b, 0) / zone._levels.length;
        zone.sources.push(...cand.sources);
        placed = true;
        break;
      }
    }
    if (!placed) {
      merged.push({
        level: cand.level,
        _levels: [cand.level],
        sources: cand.sources.slice(),
        strong: false,
      });
    }
  }
  for (const zone of merged) {
    const uniq = [...new Set(zone.sources)];
    zone.strong = uniq.length >= 2;
    zone.label = uniq.join(' + ');
  }
  return merged;
}

function pickNearestBelow(price, zones) {
  const below = zones.filter((z) => z.level < price).sort((a, b) => b.level - a.level);
  return below;
}

function pickNearestAbove(price, zones) {
  const above = zones.filter((z) => z.level > price).sort((a, b) => a.level - b.level);
  return above;
}

function zoneToFields(zone) {
  if (!zone) {
    return { level: null, kind: null, strong: false };
  }
  return { level: zone.level, kind: zone.label, strong: !!zone.strong };
}

export function flipSupportResistanceCandidates(lows, highs, closes) {
  const supports = [];
  const resistances = [];
  if (!closes || !closes.length) return { supports, resistances };
  const hiPivots = findPivots(highs, PIVOT_WING_4H, 'high');
  const loPivots = findPivots(lows, PIVOT_WING_4H, 'low');
  for (const piv of hiPivots) {
    let broke = false;
    for (let j = piv.idx + 1; j < closes.length; j++) {
      if (Number(closes[j]) > piv.value) {
        broke = true;
        break;
      }
    }
    if (broke) supports.push({ level: piv.value, sources: ['old resistance'] });
  }
  for (const piv of loPivots) {
    let broke = false;
    for (let j = piv.idx + 1; j < closes.length; j++) {
      if (Number(closes[j]) < piv.value) {
        broke = true;
        break;
      }
    }
    if (broke) resistances.push({ level: piv.value, sources: ['old support'] });
  }
  return { supports, resistances };
}

/**
 * @param {object} opts
 * @param {number} opts.price
 * @param {number[]} [opts.h4] - 4H highs
 * @param {number[]} [opts.l4] - 4H lows
 * @param {number[]} [opts.c4] - 4H closes
 * @param {number} [opts.sma200]
 * @param {number} [opts.ema50]
 * @param {number} [opts.ema100]
 * @param {number} [opts.week52H]
 * @param {number} [opts.week52L]
 * @param {boolean} [opts.useFourHour] - false → caller should use daily fallback instead
 */
export function lauraSupportResistance(opts) {
  const empty = {
    support: null,
    resistance: null,
    supportKind: null,
    resistanceKind: null,
    support2: null,
    resistance2: null,
    support2Kind: null,
    resistance2Kind: null,
    supportStrong: false,
    resistanceStrong: false,
    support2Strong: false,
    resistance2Strong: false,
    source: 'none',
  };
  const price = Number(opts && opts.price);
  if (!Number.isFinite(price)) return empty;

  if (!opts || !opts.useFourHour || !opts.h4 || !opts.l4) return { ...empty, source: 'daily-fallback' };

  const h4 = opts.h4;
  const l4 = opts.l4;
  const c4 = opts.c4 && opts.c4.length === h4.length ? opts.c4 : h4.map((_, i) => (h4[i] + l4[i]) / 2);

  const supportCands = [];
  const resistCands = [];

  for (const piv of findPivots(l4, PIVOT_WING_4H, 'low')) {
    addCandidate(supportCands, piv.value, '4h swing low', price);
  }
  for (const piv of findPivots(h4, PIVOT_WING_4H, 'high')) {
    addCandidate(resistCands, piv.value, '4h swing high', price);
  }

  const flips = flipSupportResistanceCandidates(l4, h4, c4);
  for (const s of flips.supports) addCandidate(supportCands, s.level, 'old resistance', price);
  for (const r of flips.resistances) addCandidate(resistCands, r.level, 'old support', price);

  addCandidate(supportCands, opts.sma200, '200 SMA', price);
  addCandidate(resistCands, opts.sma200, '200 SMA', price);
  addCandidate(supportCands, opts.ema50, '50 EMA', price);
  addCandidate(resistCands, opts.ema50, '50 EMA', price);
  addCandidate(supportCands, opts.ema100, '100 EMA', price);
  addCandidate(resistCands, opts.ema100, '100 EMA', price);

  const week52L = opts.week52L != null ? Number(opts.week52L) : null;
  const week52H = opts.week52H != null ? Number(opts.week52H) : null;
  if (Number.isFinite(week52L) && week52L < price) addCandidate(supportCands, week52L, '52-week low', price);
  if (Number.isFinite(week52H) && week52H > price) addCandidate(resistCands, week52H, '52-week high', price);

  const supZones = mergeCandidateList(supportCands);
  const resZones = mergeCandidateList(resistCands);

  const supBelow = pickNearestBelow(price, supZones);
  const resAbove = pickNearestAbove(price, resZones);

  const s1 = zoneToFields(supBelow[0]);
  const s2 = zoneToFields(supBelow[1]);
  const r1 = zoneToFields(resAbove[0]);
  const r2 = zoneToFields(resAbove[1]);

  return {
    support: s1.level,
    supportKind: s1.kind,
    supportStrong: s1.strong,
    support2: s2.level,
    support2Kind: s2.kind,
    support2Strong: s2.strong,
    resistance: r1.level,
    resistanceKind: r1.kind,
    resistanceStrong: r1.strong,
    resistance2: r2.level,
    resistance2Kind: r2.kind,
    resistance2Strong: r2.strong,
    source: '4h-extended',
  };
}

/** Daily-bar fallback (legacy swingLevels + ccFixedResistance for resistance). */
export const FOUR_H_CANDLE_COUNTBACK = 300;
/** 1H extended fallback when 4H is sparse — ~120×1H → ~30 4H bars (enough for pivots; 1200 stalled MU scoring). */
export const FOUR_H_1H_FALLBACK_COUNTBACK = 480;

export async function loadFourHourExtendedCandles(symbol, getJson, env, opts) {
  const sym = String(symbol || '').toUpperCase();
  if (!getJson || !env || !env.MD_TOKEN) return null;
  const countback = (opts && opts.countback != null) ? Number(opts.countback) : FOUR_H_CANDLE_COUNTBACK;
  const q = `extended=true&countback=${countback}&token=${env.MD_TOKEN}`;
  const url4h = `https://api.marketdata.app/v1/stocks/candles/4H/${sym}/?${q}`;
  try {
    const raw = await getJson(url4h);
    const sorted = sortCandleArrays(raw);
    if (sorted && sorted.c.length >= PIVOT_WING_4H * 2 + 5) {
      return { h: sorted.h, l: sorted.l, c: sorted.c, t: sorted.t, via: '4H' };
    }
  } catch { /* try 1H aggregate */ }
  try {
    const url1h = `https://api.marketdata.app/v1/stocks/candles/1H/${sym}/?extended=true&countback=${FOUR_H_1H_FALLBACK_COUNTBACK}&token=${env.MD_TOKEN}`;
    const raw1 = await getJson(url1h);
    const agg = aggregate1hTo4h(raw1);
    if (agg && agg.c.length >= PIVOT_WING_4H * 2 + 5) {
      return { h: agg.h, l: agg.l, c: agg.c, t: agg.t, via: '1H-agg' };
    }
  } catch { /* no intraday */ }
  return null;
}

export function resolveLauraLevels({
  price,
  fourHour,
  sma200,
  ema50,
  ema100,
  week52H,
  week52L,
  dailyHighs,
  dailyLows,
  swingLevelsFn,
  ccFixedResistanceFn,
}) {
  if (fourHour && fourHour.h && fourHour.h.length) {
    const laura = lauraSupportResistance({
      price,
      h4: fourHour.h,
      l4: fourHour.l,
      c4: fourHour.c,
      sma200,
      ema50,
      ema100,
      week52H,
      week52L,
      useFourHour: true,
    });
    if (laura.support != null || laura.resistance != null) {
      return { ...laura, fourHourVia: fourHour.via || '4H' };
    }
  }
  if (dailyHighs && dailyLows && swingLevelsFn && ccFixedResistanceFn) {
    return applyDailySupportResistanceFallback({
      price,
      highs: dailyHighs,
      lows: dailyLows,
      sma200,
      week52H,
      week52L,
      swingLevelsFn,
      ccFixedResistanceFn,
    });
  }
  return lauraSupportResistance({ price, useFourHour: false });
}

export function applyDailySupportResistanceFallback({
  price,
  highs,
  lows,
  sma200,
  week52H,
  week52L,
  swingLevelsFn,
  ccFixedResistanceFn,
}) {
  const adj = swingLevelsFn(highs, lows, 60, { price, week52H, week52L });
  const ccRes = ccFixedResistanceFn(highs, lows, sma200, price);
  return {
    support: adj.support,
    supportKind: adj.supportKind,
    support2: null,
    support2Kind: null,
    supportStrong: false,
    support2Strong: false,
    resistance: ccRes.resistance != null ? ccRes.resistance : adj.resistance,
    resistanceKind: ccRes.resistanceKind || adj.resistanceKind,
    resistance2: null,
    resistance2Kind: null,
    resistanceStrong: false,
    resistance2Strong: false,
    source: 'daily-fallback',
  };
}