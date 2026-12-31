/**
 * IA-Mean-Reversion [3.6] proxy — Wilder RSI(14) → EMA(9) → (rsi − 50) / 12.5 on 4H closes.
 * Display-only open MR; grading uses TradingView webhook closed readings.
 * Calibrated per ONBOARDING.md (scale 12.5, not rescale).
 */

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

/** MarketData-style 4H candle object → oldest-first closes. */
export function fourHourClosesFromCandles(fourHour) {
  if (!fourHour || !Array.isArray(fourHour.c) || !fourHour.c.length) return null;
  return fourHour.c.map((x) => Number(x)).filter((x) => Number.isFinite(x));
}

/**
 * Closed-bar MR from history only (last bar fully closed).
 * @param {number[]} closesOldestFirst
 */
export function computeClosedBarIaMr(closesOldestFirst) {
  const v = calcMeanRev(closesOldestFirst);
  const n = finite(v);
  return n == null ? null : n;
}

/**
 * Provisional MR: treat the latest 4H bar as still forming — replace its close with live price.
 * @param {number[]} closesOldestFirst
 * @param {number} livePrice
 */
export function computeOpenIaMr(closesOldestFirst, livePrice) {
  const lp = finite(livePrice);
  if (!closesOldestFirst || closesOldestFirst.length < IA_MR_MIN_CLOSES || lp == null) return null;
  const series = closesOldestFirst.slice();
  series[series.length - 1] = lp;
  const v = calcMeanRev(series);
  const n = finite(v);
  return n == null ? null : n;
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