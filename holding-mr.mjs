/**
 * MR resolution for My Holdings (same precedence as dashboard effectiveMrStatus).
 */

function finiteMr(v) {
  const n = Number(v);
  return isFinite(n) ? n : null;
}

export function normalizeMrTicker(symbol) {
  return String(symbol || '').toUpperCase();
}

/** @param {number} ts epoch ms */
export function formatMrAgeShort(ts, now = Date.now()) {
  const n = finiteMr(ts);
  if (n == null || n <= 0) return '';
  const m = (now - n) / 60000;
  if (m < 1) return 'just now';
  if (m < 60) return `${Math.max(1, Math.round(m))}m ago`;
  const h = m / 60;
  if (h < 24) return `${Math.round(h)}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

export function formatMrSigned(n) {
  const v = finiteMr(n);
  if (v == null) return null;
  return `${v > 0 ? '+' : ''}${v.toFixed(2)}`;
}

/**
 * @param {string} symbol
 * @param {{ ethMr?: { value?, source?, updatedAt? }, apiSignal?: { mr_value?, source?, updated_at? } }} sources
 */
export function resolveHoldingsMr(symbol, sources = {}) {
  const card = sources.ethMr || null;
  const apiSig = sources.apiSignal || null;

  const apiManual = apiSig && apiSig.source === 'manual' && finiteMr(apiSig.mr_value) != null;
  if (apiManual) {
    const v = finiteMr(apiSig.mr_value);
    return { value: v, updatedAt: apiSig.updated_at, source: 'manual' };
  }

  let live = null;
  let at = null;
  if (apiSig && apiSig.source !== 'manual' && finiteMr(apiSig.mr_value) != null) {
    live = finiteMr(apiSig.mr_value);
    at = apiSig.updated_at;
  } else if (card && card.source !== 'manual' && finiteMr(card.value) != null) {
    live = finiteMr(card.value);
    at = card.updatedAt;
  }
  if (live == null && !apiSig && card && card.source === 'manual' && finiteMr(card.value) != null) {
    return { value: finiteMr(card.value), updatedAt: card.updatedAt, source: 'manual' };
  }
  if (live != null) {
    return { value: live, updatedAt: at, source: apiSig ? 'webhook' : 'card', };
  }
  return { value: null, updatedAt: null, source: null };
}

const STOCK_SHARE_HINT = 'Not graded — tap Group if this is part of an options trade';

/**
 * Plain share rows are not Laura-scored options health.
 * @param {string} symbol
 * @param {ReturnType<typeof resolveHoldingsMr>} mrResolved
 * @param {Date|number} [now]
 */
export function buildUngradedStockShareHealth(symbol, mrResolved, now = Date.now()) {
  const age = mrResolved && mrResolved.value != null
    ? formatMrAgeShort(mrResolved.updatedAt, now instanceof Date ? now.getTime() : now)
    : '';
  let mrPart = 'No MR feed';
  if (mrResolved && mrResolved.value != null) {
    const signed = formatMrSigned(mrResolved.value);
    mrPart = `MR ${signed}${age ? ` (${age})` : ''}`;
  }
  const primaryLine = `Shares — ${mrPart}`;
  return {
    ungraded: true,
    excludeFromSummary: true,
    level: 'ungraded',
    score: null,
    reasons: [],
    lauraLine: primaryLine,
    safetyLine: STOCK_SHARE_HINT,
    hintLine: STOCK_SHARE_HINT,
    primaryLine,
  };
}