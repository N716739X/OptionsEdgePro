/**
 * Dashboard / watchlist tie-break when letter grade and score match.
 */

import { isMrStale } from './mr-4h-schedule.mjs';

export function finiteMr(v) {
  if (v == null || v === '') return null;
  const n = typeof v === 'number' ? v : Number(String(v).trim());
  return Number.isFinite(n) ? n : null;
}

/** 0 = fresh MR, 1 = stale MR, 2 = no MR reading */
export function mrTieFreshnessTier(mr, mrRecord, nowMs) {
  const n = finiteMr(mr);
  if (n == null) return 2;
  const now = nowMs == null ? Date.now() : nowMs;
  if (mrRecord && isMrStale(mrRecord, now)) return 1;
  return 0;
}

/**
 * Within a grade+score tie: fresh MR before stale/none; then MR value
 * (buy strategies: deepest negative first; CC: highest positive first).
 */
export function compareMrForGradeTieBreak(mrA, tierA, mrB, tierB, strategy) {
  const ta = Number(tierA) || 0;
  const tb = Number(tierB) || 0;
  if (ta !== tb) return ta - tb;
  const a = finiteMr(mrA);
  const b = finiteMr(mrB);
  if (a == null && b == null) return 0;
  if (a == null) return 1;
  if (b == null) return -1;
  if (strategy === 'cc') return b - a;
  return a - b;
}