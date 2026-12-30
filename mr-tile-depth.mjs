/**
 * Display-only MR tile depth bands (dashboard / analyzer headers / watchlist cards).
 * Does not change scoring thresholds (A-grade MR ≤ −2 unchanged).
 */

/** Match sl-vs-msl-laura.mjs structure touch bands. */
export const MR_TILE_SMA_TOUCH_PCT = 2.5;
export const MR_TILE_SUPPORT_TOUCH_PCT = 2;

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function mrTileNearLevel(price, level, pctBand) {
  const p = num(price);
  const l = num(level);
  if (p == null || l == null || l <= 0) return false;
  return (Math.abs(p - l) / l) * 100 <= pctBand;
}

/** Price within touch bands of daily 200 SMA or listed support (same as SL vs MSL confluence). */
export function priceAtSupportOrSma(price, sma200, support) {
  const p = num(price);
  if (p == null) return false;
  const sma = num(sma200);
  if (sma != null && sma > 0 && mrTileNearLevel(p, sma, MR_TILE_SMA_TOUCH_PCT)) return true;
  if (mrTileNearLevel(p, support, MR_TILE_SUPPORT_TOUCH_PCT)) return true;
  return false;
}

export const MR_TILE_DEPTH_TOOLTIP =
  'Mean reversion depth (display only): above −1.0 = early/wait; −1.0 to −1.5 = building; −1.5 to −2.0 = close to Laura’s buy zone; −2.0 or lower = ideal entry (★). Grading still requires MR ≤ −2 for an A.';

/**
 * @param {number|null|undefined} mr
 * @returns {{ band: 'red'|'amber'|'green'|'ideal'|null, star: boolean }}
 */
export function classifyMrTileDepth(mr) {
  const v = num(mr);
  if (v == null) return { band: null, star: false };
  if (v > -1.0) return { band: 'red', star: false };
  if (v > -1.5) return { band: 'amber', star: false };
  if (v > -2.0) return { band: 'green', star: false };
  return { band: 'ideal', star: true };
}

export function mrTileDepthCssClass(band) {
  if (!band) return 'mini-na';
  return `mini-mr-${band}`;
}

export function mrTileDepthColor(band) {
  switch (band) {
    case 'red': return 'var(--fail)';
    case 'amber': return 'var(--yellow)';
    case 'green': return 'var(--pass)';
    case 'ideal': return '#00ff88';
    default: return 'var(--text-muted)';
  }
}