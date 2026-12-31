/**
 * Cash-open MR snapshot (one per ticker per session) — display only until next 4H close.
 */

import {
  isMrStale,
  latestClosed4hBarCloseMs,
  mrBarCloseMsFromKey,
  nextUs4hBarCloseMs,
  nyDateParts,
  nyLocalToUtcMs,
  formatMrPendingCt,
} from './mr-4h-schedule.mjs';
import { openMrMatchesClosed, mrRoundedForDisplay } from './ia-mean-reversion.mjs';

export const MR_CASH_OPEN_CT_H = 8;
export const MR_CASH_OPEN_CT_M = 30;
const TZ_CT = 'America/Chicago';

export function nySessionDateString(nowMs) {
  const p = nyDateParts(nowMs == null ? Date.now() : nowMs);
  const mm = String(p.m).padStart(2, '0');
  const dd = String(p.d).padStart(2, '0');
  return `${p.y}-${mm}-${dd}`;
}

export function isNyWeekday(nowMs) {
  const wd = nyDateParts(nowMs).wd;
  return wd !== 'Sat' && wd !== 'Sun';
}

/** 8:30 AM CT = 9:30 AM ET (cash equity open) on the NY session date. */
export function cashEquityOpenMs(nowMs) {
  const now = nowMs == null ? Date.now() : nowMs;
  const p = nyDateParts(now);
  return nyLocalToUtcMs(p.y, p.m, p.d, 9, 30);
}

export function isAfterCashEquityOpen(nowMs) {
  const now = nowMs == null ? Date.now() : nowMs;
  return now >= cashEquityOpenMs(now);
}

/** Weekday session between cash open and the next scheduled 4H close. */
export function inOpenMrWindow(nowMs) {
  const now = nowMs == null ? Date.now() : nowMs;
  if (!isNyWeekday(now)) return false;
  if (!isAfterCashEquityOpen(now)) return false;
  const nextClose = nextUs4hBarCloseMs(now);
  return now < nextClose;
}

/**
 * Closed-candle MR is already current at the open (skip Open MR).
 * True when the webhook reading is not stale after cash open, or the last closed bar ended
 * within 90 minutes before cash open (overnight/premarket 4H close still applies at the bell).
 */
export function closedMrAlreadyCurrentAtOpen(mrRecord, nowMs) {
  if (!mrRecord || mrRecord.value == null || !Number.isFinite(Number(mrRecord.value))) return false;
  const now = nowMs == null ? Date.now() : nowMs;
  if (!isAfterCashEquityOpen(now) || !inOpenMrWindow(now)) return false;
  if (!isMrStale(mrRecord, now)) return true;
  const barKey = mrRecord.barKey != null ? mrRecord.barKey : mrRecord.bar_key;
  if (barKey == null || !Number.isFinite(Number(barKey))) return false;
  const cashOpen = cashEquityOpenMs(now);
  const latestClose = latestClosed4hBarCloseMs(now);
  const barClose = mrBarCloseMsFromKey(barKey);
  if (barClose != null && barClose >= latestClose - 60000 && barClose <= cashOpen + 90 * 60000) return true;
  return false;
}

export function shouldSkipOpenMr({ closedMr, openMr, mrRecord, nowMs }) {
  if (openMr == null || !Number.isFinite(Number(openMr))) return true;
  const closed = mrRoundedForDisplay(closedMr);
  if (closedMrAlreadyCurrentAtOpen(mrRecord, nowMs)) return true;
  if (closed != null && openMrMatchesClosed(openMr, closed)) return true;
  return false;
}

export function shouldDisplayOpenMr({ openSnap, mrRecord, closedMr, nowMs }) {
  if (!openSnap || openSnap.value == null || !Number.isFinite(Number(openSnap.value))) return false;
  if (!inOpenMrWindow(nowMs)) return false;
  return !shouldSkipOpenMr({
    closedMr: closedMr != null ? closedMr : (mrRecord && mrRecord.value),
    openMr: openSnap.value,
    mrRecord,
    nowMs,
  });
}

export function formatOpenMrLine(value, capturedAtMs, nowMs) {
  const v = mrRoundedForDisplay(value, 2);
  if (v == null) return '';
  const signed = (v > 0 ? '+' : '') + v.toFixed(2);
  const cap = capturedAtMs != null ? Number(capturedAtMs) : null;
  const timePart = cap != null && Number.isFinite(cap)
    ? new Intl.DateTimeFormat('en-US', {
      timeZone: TZ_CT,
      hour: 'numeric',
      minute: '2-digit',
      timeZoneName: 'short',
    }).format(new Date(cap))
    : '';
  const pending = formatMrPendingCt(nowMs);
  const closeHint = pending.replace(/^MR pending — /, '');
  return `Open MR ${signed}${timePart ? ` (${timePart}, provisional` : ' (provisional'} — ${closeHint})`;
}

export function buildOpenMrPayload(snap, mrRecord, closedMr, nowMs) {
  if (!shouldDisplayOpenMr({ openSnap: snap, mrRecord, closedMr, nowMs })) return null;
  return {
    value: snap.value,
    capturedAt: snap.capturedAt,
    label: formatOpenMrLine(snap.value, snap.capturedAt, nowMs),
  };
}