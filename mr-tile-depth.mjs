/**
 * Display-only MR tile depth bands (dashboard / analyzer headers / watchlist cards).
 * Shared priceAtSupportOrSma() also feeds A-grade MR gate (mr-a-grade-gate.mjs).
 */

/** Price within this fraction above a support level counts as “at support”. */
export const AT_SUPPORT_PCT = 0.02;

/** Price within this fraction of the 200 SMA (above or below) counts as at the SMA. */
export const AT_SMA_TOUCH_PCT = 0.02;

export const MR_BUY_A_ROW_LABEL =
  'MR ≤ −2 (or ≤ −1.5 at support) — required for an A';

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function priceNearSma(price, sma200) {
  const p = num(price);
  const s = num(sma200);
  if (p == null || s == null || s <= 0) return false;
  return Math.abs(p - s) / s <= AT_SMA_TOUCH_PCT;
}

/** Support must sit below spot; price at or up to AT_SUPPORT_PCT above that level. */
function priceNearSupportAbove(price, support) {
  const p = num(price);
  const s = num(support);
  if (p == null || s == null || s <= 0) return false;
  if (p < s) return false;
  return (p - s) / s <= AT_SUPPORT_PCT;
}

/**
 * Same support / 200 SMA levels as the Find Best price bar (card support + sma200).
 * If neither level is available, returns false (never assume at support).
 */
export function priceAtSupportOrSma(price, sma200, support) {
  const p = num(price);
  if (p == null) return false;
  const sma = num(sma200);
  const sup = num(support);
  const hasSma = sma != null && sma > 0;
  const hasSup = sup != null && sup > 0;
  if (!hasSma && !hasSup) return false;
  if (hasSma && priceNearSma(p, sma)) return true;
  if (hasSup && priceNearSupportAbove(p, sup)) return true;
  return false;
}

export const MR_TILE_DEPTH_TOOLTIP =
  'Mean reversion depth (display only): above −1.0 = early/wait; −1.0 to −1.5 = building; −1.5 to −2.0 = close to Laura’s buy zone; −2.0 or lower = ideal entry (★). '
  + 'An A still requires MR ≤ −2, or MR ≤ −1.5 with price at support or the 200 SMA.';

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