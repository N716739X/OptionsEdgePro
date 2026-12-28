/**
 * Merge per-user MR webhook / manual readings into analyzer card state.
 */

import { resolveHoldingsMr, normalizeMrTicker, formatMrAgeShort, formatMrSigned } from './holding-mr.mjs';

function normalizeMrIntervalLabel(interval) {
  const s = String(interval || '4h').trim().toLowerCase();
  if (!s || s === '4h') return '4h';
  if (s === '240' || s === '240m') return '4h';
  if (s === '60' || s === '60m' || s === '1h') return '1h';
  return s;
}

/**
 * Scorecard / criterion display for a live MR reading.
 * @param {number|null} mr
 * @param {{ interval?, updatedAt?, updated_at? }|null} mrRec
 */
export function formatAnalyzerMrValStr(mr, mrRec, nowMs) {
  const v = Number(mr);
  if (mr == null || !Number.isFinite(v)) return 'No reading';
  const signed = formatMrSigned(v) || String(v);
  const iv = normalizeMrIntervalLabel(mrRec && mrRec.interval);
  const ts = mrRec && (mrRec.updatedAt != null ? mrRec.updatedAt : mrRec.updated_at);
  const age = ts != null ? formatMrAgeShort(ts, nowMs) : '';
  if (iv && age) return `${signed} (${iv}, ${age})`;
  if (iv) return `${signed} (${iv})`;
  return signed;
}

/**
 * @param {string} ticker
 * @param {{ ethMr?: object|null, apiSignal?: object|null }} sources
 * @returns {object|null} patch for applyLocalMr-style updates
 */
export function buildAnalyzerMrCardPatch(ticker, sources = {}) {
  const resolved = resolveHoldingsMr(normalizeMrTicker(ticker), sources);
  if (resolved.value == null) return null;
  const v = resolved.value;
  return {
    mr_value: v,
    mr: v,
    signal: v <= -2 ? 'buy' : v >= 2 ? 'sell' : 'neutral',
    source: resolved.source === 'manual' ? 'manual' : 'webhook',
    updated_at: resolved.updatedAt,
    updatedAt: resolved.updatedAt,
    interval: (sources.apiSignal && sources.apiSignal.interval) || '4h',
  };
}

export { resolveHoldingsMr, normalizeMrTicker };