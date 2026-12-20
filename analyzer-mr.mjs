/**
 * Merge per-user MR webhook / manual readings into analyzer card state.
 */

import { resolveHoldingsMr, normalizeMrTicker } from './holding-mr.mjs';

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