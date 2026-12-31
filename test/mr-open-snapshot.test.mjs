import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  shouldSkipOpenMr,
  shouldDisplayOpenMr,
  closedMrAlreadyCurrentAtOpen,
  formatOpenMrLine,
  inOpenMrWindow,
  cashEquityOpenMs,
} from '../mr-open-snapshot.mjs';
import { nyLocalToUtcMs, mrBarCloseMsFromKey } from '../mr-4h-schedule.mjs';

test('formatOpenMrLine includes provisional and next close hint', () => {
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  const line = formatOpenMrLine(-1.9, now + 5 * 60000, now);
  assert.match(line, /Open MR -1\.90/);
  assert.match(line, /provisional/i);
  assert.match(line, /next update ~|next candle close ~|11:00/i);
});

test('skips open MR when rounded value matches closed webhook MR', () => {
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  assert.equal(shouldSkipOpenMr({
    closedMr: -1.45,
    openMr: -1.451,
    mrRecord: { value: -1.45, barKey: nyLocalToUtcMs(2026, 6, 2, 4, 0), updatedAt: now },
    nowMs: now,
  }), true);
});

test('skips open MR when webhook bar close is the latest closed bar at cash open', () => {
  const sessionMorning = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  const barOpen = nyLocalToUtcMs(2026, 6, 2, 4, 0);
  const mrRecord = {
    value: -1.2,
    barKey: barOpen,
    updatedAt: mrBarCloseMsFromKey(barOpen) + 60_000,
  };
  assert.ok(inOpenMrWindow(sessionMorning));
  assert.equal(closedMrAlreadyCurrentAtOpen(mrRecord, sessionMorning), true);
});

test('shouldDisplayOpenMr false when skip rules apply', () => {
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 5);
  const snap = { value: -1.45, capturedAt: now };
  const mrRecord = { value: -1.45, barKey: nyLocalToUtcMs(2026, 6, 2, 4, 0), updatedAt: now };
  assert.equal(shouldDisplayOpenMr({ openSnap: snap, mrRecord, closedMr: -1.45, nowMs: now }), false);
});

test('cash equity open is 9:30 ET on the NY session date', () => {
  const open = cashEquityOpenMs(nyLocalToUtcMs(2026, 1, 5, 12, 0));
  assert.equal(open, nyLocalToUtcMs(2026, 1, 5, 9, 30));
});