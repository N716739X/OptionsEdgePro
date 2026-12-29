/**
 * 200-day SMA for analyzer Find Best / Grade (fetchPriceData).
 * MarketData daily candles may return <200 bars for newer listings (e.g. SPCX);
 * still attempt TwelveData SMA when local series cannot compute 200 SMA.
 */

export const SMA200_MIN_BARS = 200;

export function sma200FromCloseSeries(closes) {
  const c = Array.isArray(closes) ? closes : [];
  const dailyBarCount = c.length;
  if (dailyBarCount < SMA200_MIN_BARS) {
    return { sma200: NaN, dailyBarCount };
  }
  let sum = 0;
  for (let i = dailyBarCount - SMA200_MIN_BARS; i < dailyBarCount; i++) {
    const v = Number(c[i]);
    if (!Number.isFinite(v)) return { sma200: NaN, dailyBarCount };
    sum += v;
  }
  return { sma200: sum / SMA200_MIN_BARS, dailyBarCount };
}

/** True when we should call TwelveData /sma after MarketData candles. */
export function needsExternalSma200Fallback(ind) {
  if (!ind) return true;
  return !Number.isFinite(ind.sma200);
}

/**
 * @param {number|null|undefined} sma200
 * @param {number|null|undefined} dailyBarCount
 * @returns {{ type: 'value'|'short_history'|'missing', sma200?: number, text: string }}
 */
export function analyzerSma200Stat(sma200, dailyBarCount) {
  if (sma200 != null && Number.isFinite(Number(sma200))) {
    return { type: 'value', sma200: Number(sma200), text: '' };
  }
  if (dailyBarCount != null && Number(dailyBarCount) < SMA200_MIN_BARS) {
    return { type: 'short_history', text: 'n/a (<200 days of history)' };
  }
  return { type: 'missing', text: '—' };
}