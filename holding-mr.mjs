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

export const MR_GAUGE_MIN = -2.5;
export const MR_GAUGE_MAX = 2.5;
export const MR_GAUGE_STALE_MS = 8 * 60 * 60 * 1000;
export const MR_GAUGE_TOOLTIP =
  "Mean reversion (4h). −2 = oversold, Laura's buy zone; +2 = stretched.";

const STOCK_SHARE_HINT = 'Not graded — tap Group if this is part of an options trade';

export function clampMrGaugeValue(value) {
  const n = finiteMr(value);
  if (n == null) return null;
  return Math.max(MR_GAUGE_MIN, Math.min(MR_GAUGE_MAX, n));
}

/** @param {number} value */
export function mrGaugeMarkerPct(value) {
  const c = clampMrGaugeValue(value);
  if (c == null) return null;
  return ((c - MR_GAUGE_MIN) / (MR_GAUGE_MAX - MR_GAUGE_MIN)) * 100;
}

/** Tick position % for −2, 0, +2 on the −2.5..+2.5 scale */
export function mrGaugeTickPct(tickValue) {
  return mrGaugeMarkerPct(tickValue);
}

/** @param {number} value */
export function mrGaugeLabel(value) {
  const n = finiteMr(value);
  if (n == null) return null;
  if (n <= -2) return 'Oversold';
  if (n <= -1) return 'Leaning low';
  if (n < 1) return 'Neutral';
  if (n < 2) return 'Leaning high';
  return 'Stretched';
}

export function mrGaugeStale(updatedAt, now = Date.now()) {
  const t = finiteMr(updatedAt);
  if (t == null) return false;
  const n = now instanceof Date ? now.getTime() : now;
  return (n - t) > MR_GAUGE_STALE_MS;
}

/** Age for gauge chip: "20h", "5m", "now" — no "ago" suffix */
export function formatMrAgeCompact(ts, now = Date.now()) {
  const n = finiteMr(ts);
  if (n == null || n <= 0) return '';
  const m = (now - n) / 60000;
  if (m < 1) return 'now';
  if (m < 60) return `${Math.max(1, Math.round(m))}m`;
  const h = m / 60;
  if (h < 24) return `${Math.round(h)}h`;
  return `${Math.round(h / 24)}d`;
}

/**
 * @param {{ value?: number|null, updatedAt?: number|null }} mrResolved
 * @param {Date|number} [now]
 */
export function buildMrGaugeModel(mrResolved, now = Date.now()) {
  if (!mrResolved || mrResolved.value == null) {
    return {
      hasFeed: false,
      stale: false,
      ageCompact: '',
      label: null,
      value: null,
      markerPct: null,
      signed: null,
    };
  }
  const value = mrResolved.value;
  const stale = mrGaugeStale(mrResolved.updatedAt, now);
  return {
    hasFeed: true,
    value,
    signed: formatMrSigned(value),
    markerPct: mrGaugeMarkerPct(value),
    label: mrGaugeLabel(value),
    ageCompact: formatMrAgeCompact(mrResolved.updatedAt, now),
    stale,
  };
}

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/"/g, '&quot;');
}

/** @param {ReturnType<typeof buildMrGaugeModel>} model */
export function buildMrGaugeHtml(model) {
  const tip = escHtml(MR_GAUGE_TOOLTIP);
  if (!model || !model.hasFeed) {
    return (
      `<span class="mr-gauge-wrap" title="${tip}">` +
      '<span class="mr-gauge-track mr-gauge-empty" role="img" aria-label="No MR feed">' +
      '<span class="mr-gauge-empty-label">No MR feed</span></span></span>'
    );
  }
  const pct = model.markerPct != null ? model.markerPct : 50;
  const staleCls = model.stale ? ' is-stale' : '';
  const staleTag = model.stale ? '<span class="mr-gauge-stale-tag">stale</span>' : '';
  const age = model.ageCompact
    ? `<span class="mr-gauge-age">${escHtml(model.ageCompact)}</span>`
    : '';
  return (
    `<span class="mr-gauge-wrap${staleCls}" title="${tip}">` +
    '<span class="mr-gauge-layout">' +
    `<span class="mr-gauge-track" role="img" aria-label="MR ${escHtml(model.signed)} ${escHtml(model.label)}">` +
  '<span class="mr-gauge-gradient"></span>' +
  '<span class="mr-gauge-tick" style="left:10%"></span>' +
  '<span class="mr-gauge-tick" style="left:50%"></span>' +
  '<span class="mr-gauge-tick" style="left:90%"></span>' +
  `<span class="mr-gauge-marker" style="left:${pct}%"></span>` +
    '</span>' +
    '<span class="mr-gauge-meta">' +
    `<span class="mr-gauge-val">${escHtml(model.signed)}</span>` +
    `<span class="mr-gauge-zone">${escHtml(model.label)}</span>` +
    age +
    staleTag +
    '</span></span></span>'
  );
}

/**
 * Plain share rows are not Laura-scored options health.
 * @param {string} symbol
 * @param {ReturnType<typeof resolveHoldingsMr>} mrResolved
 * @param {Date|number} [now]
 */
export function buildUngradedStockShareHealth(symbol, mrResolved, now = Date.now()) {
  const mrGauge = buildMrGaugeModel(mrResolved, now);
  const primaryLine = 'Shares';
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
    mrGauge,
  };
}