/**
 * IA-Mean-Reversion [3.6] proxy — Wilder RSI(14) → EMA(9) → (rsi − 50) / 12.5 on 4H closes.
 * Display-only open MR; grading uses TradingView webhook closed readings.
 * Calibrated per ONBOARDING.md (scale 12.5, not rescale).
 */

import {
  MR_4H_BAR_MS,
  mrBarCloseMsFromKey,
} from './mr-4h-schedule.mjs';
import { sortCandleArrays } from './support-resistance.mjs';

export const IA_MR_RSI_PERIOD = 14;
export const IA_MR_EMA_PERIOD = 9;
export const IA_MR_SCALE = 12.5;
export const IA_MR_MIN_CLOSES = 30;

/** @param {number[]} closes oldest-first */
export function calcMeanRev(closes) {
  if (!closes || closes.length < IA_MR_MIN_CLOSES) return NaN;
  const period = IA_MR_RSI_PERIOD;
  const emaP = IA_MR_EMA_PERIOD;
  const scale = IA_MR_SCALE;
  const gains = [];
  const losses = [];
  for (let i = 1; i < closes.length; i++) {
    const diff = closes[i] - closes[i - 1];
    gains.push(Math.max(0, diff));
    losses.push(Math.max(0, -diff));
  }
  let avgG = 0;
  let avgL = 0;
  for (let j = 0; j < period; j++) { avgG += gains[j]; avgL += losses[j]; }
  avgG /= period;
  avgL /= period;
  const rsiSeries = [];
  for (let k = period; k < gains.length; k++) {
    avgG = (avgG * (period - 1) + gains[k]) / period;
    avgL = (avgL * (period - 1) + losses[k]) / period;
    rsiSeries.push(avgL === 0 ? 100 : 100 - (100 / (1 + avgG / avgL)));
  }
  if (rsiSeries.length < emaP) return NaN;
  const mult = 2 / (emaP + 1);
  let ema = rsiSeries[0];
  for (let m = 1; m < rsiSeries.length; m++) {
    ema = (rsiSeries[m] - ema) * mult + ema;
  }
  return (ema - 50) / scale;
}

function finite(n) {
  const v = Number(n);
  return Number.isFinite(v) ? v : null;
}

/** Normalize MarketData / aggregated candle `t[i]` to unix ms. */
export function candleTimeMs(t, i) {
  if (!t || !Number.isFinite(t[i])) return null;
  const v = Number(t[i]);
  return v > 1e12 ? v : v * 1000;
}

/**
 * Bar close (ms) for one candle row.
 * MarketData native 4H: `t` is bar open. 1H-agg fallback: `t` is ET bucket close (see support-resistance).
 */
export function fourHourBarCloseMsFromCandle(t, i, fourHour) {
  const ms = candleTimeMs(t, i);
  if (ms == null) return null;
  const via = fourHour && fourHour.via;
  if (via === '1H-agg') return ms;
  return ms + MR_4H_BAR_MS;
}

/** MarketData-style 4H candle object → oldest-first closes (timestamps ignored). */
export function fourHourClosesFromCandles(fourHour) {
  if (!fourHour || !Array.isArray(fourHour.c) || !fourHour.c.length) return null;
  return fourHour.c.map((x) => Number(x)).filter((x) => Number.isFinite(x));
}

/** OHLC arrays with aligned t (oldest first). */
export function normalizeFourHourCandles(fourHour) {
  if (!fourHour) return null;
  const c = fourHour.c && fourHour.c.length ? fourHour.c.map(Number) : null;
  if (!c) return null;
  const t = fourHour.t && fourHour.t.length === c.length ? fourHour.t.map(Number) : null;
  const h = fourHour.h && fourHour.h.length === c.length ? fourHour.h : null;
  const l = fourHour.l && fourHour.l.length === c.length ? fourHour.l : null;
  if (t && h && l) {
    const sorted = sortCandleArrays({ s: 'ok', c, t, h, l });
    if (sorted) return sorted;
  }
  return { t, h, l, c };
}

/**
 * Oldest-first closes for all fully closed 4H bars up to barCloseMs (inclusive).
 * @param {{ t?: number[], c: number[] }} fourHour
 * @param {number} barCloseMs
 */
export function closesThroughFourHourBarClose(fourHour, barCloseMs) {
  const norm = normalizeFourHourCandles(fourHour);
  if (!norm || !norm.c.length || barCloseMs == null || !Number.isFinite(barCloseMs)) return null;
  const tagged = Object.assign({ via: fourHour && fourHour.via }, norm);
  const { t, c } = tagged;
  const closes = [];
  const hasT = t && t.length === c.length;
  for (let i = 0; i < c.length; i++) {
    if (!Number.isFinite(c[i])) continue;
    if (hasT) {
      const closeMs = fourHourBarCloseMsFromCandle(t, i, tagged);
      if (closeMs == null || closeMs > barCloseMs + 1000) continue;
    }
    closes.push(Number(c[i]));
  }
  return closes.length >= IA_MR_MIN_CLOSES ? closes : null;
}

/**
 * Closed-bar MR at a specific 4H bar close (webhook bar_key → bar close ms).
 */
export function computeClosedBarIaMrAtBarClose(fourHour, barCloseMs) {
  const closes = closesThroughFourHourBarClose(fourHour, barCloseMs);
  if (!closes) return null;
  const v = calcMeanRev(closes);
  const n = finite(v);
  return n == null ? null : n;
}

/**
 * Closed-bar MR from history only (last row in array = last closed bar).
 * @param {number[]} closesOldestFirst
 */
export function computeClosedBarIaMr(closesOldestFirst) {
  const v = calcMeanRev(closesOldestFirst);
  const n = finite(v);
  return n == null ? null : n;
}

/**
 * True when the latest 4H row is still forming (now before that bar's scheduled close).
 */
export function isLatestFourHourBarForming(fourHour, nowMs) {
  const norm = normalizeFourHourCandles(fourHour);
  if (!norm || !norm.c.length) return false;
  const now = nowMs == null ? Date.now() : nowMs;
  const tagged = Object.assign({ via: fourHour && fourHour.via }, norm);
  const { t, c } = tagged;
  const last = c.length - 1;
  if (!t || t.length !== c.length) return true;
  const closeMs = fourHourBarCloseMsFromCandle(t, last, tagged);
  if (closeMs == null) return true;
  return now < closeMs;
}

/**
 * Provisional MR after cash open: if the latest MD 4H bar is still forming, replace its close
 * with live spot; if the API's last row is already closed, append live spot as a new synthetic bar.
 */
export function computeOpenIaMrFromCandles(fourHour, livePrice, nowMs) {
  const norm = normalizeFourHourCandles(fourHour);
  const lp = finite(livePrice);
  if (!norm || !norm.c.length || lp == null) return null;
  const closes = norm.c.map((x) => Number(x)).filter((x) => Number.isFinite(x));
  if (closes.length < IA_MR_MIN_CLOSES) return null;
  const now = nowMs == null ? Date.now() : nowMs;
  if (isLatestFourHourBarForming(norm, now)) {
    closes[closes.length - 1] = lp;
  } else {
    closes.push(lp);
  }
  const v = calcMeanRev(closes);
  const n = finite(v);
  return n == null ? null : n;
}

/** @deprecated use computeOpenIaMrFromCandles — assumes last close is forming. */
export function computeOpenIaMr(closesOldestFirst, livePrice) {
  const lp = finite(livePrice);
  if (!closesOldestFirst || closesOldestFirst.length < IA_MR_MIN_CLOSES || lp == null) return null;
  const series = closesOldestFirst.slice();
  series[series.length - 1] = lp;
  const v = calcMeanRev(series);
  const n = finite(v);
  return n == null ? null : n;
}

/** Webhook bar_key (bar open ms) → closes through that bar's close. */
export function computeClosedBarIaMrForWebhook(fourHour, barKey) {
  const barClose = mrBarCloseMsFromKey(barKey);
  if (barClose == null) return null;
  return computeClosedBarIaMrAtBarClose(fourHour, barClose);
}

export function mrRoundedForDisplay(n, decimals = 2) {
  const v = finite(n);
  if (v == null) return null;
  const p = 10 ** decimals;
  return Math.round(v * p) / p;
}

export function openMrMatchesClosed(openMr, closedMr, decimals = 2) {
  const a = mrRoundedForDisplay(openMr, decimals);
  const b = mrRoundedForDisplay(closedMr, decimals);
  if (a == null || b == null) return false;
  return a === b;
}