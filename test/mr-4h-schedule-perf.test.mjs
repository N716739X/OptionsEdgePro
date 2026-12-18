import test from 'node:test';
import assert from 'node:assert/strict';
import { isMrStale, nyLocalToUtcMs, formatMrPendingCt } from '../mr-4h-schedule.mjs';

test('isMrStale is fast enough for dashboard use (1000 calls < 1s)', () => {
  const now = Date.UTC(2026, 11, 18, 19, 28);
  const t0 = Date.now();
  for (let i = 0; i < 1000; i++) isMrStale({ mr: 2.27, updatedAt: now - 3 * 3600e3 }, now + i * 60000);
  assert.ok(Date.now() - t0 < 1000, 'isMrStale too slow');
});

test('nyLocalToUtcMs is exact to the minute across DST', () => {
  assert.equal(nyLocalToUtcMs(2026, 12, 18, 12, 0), Date.UTC(2026, 11, 18, 17, 0));
  assert.equal(nyLocalToUtcMs(2026, 7, 1, 12, 0), Date.UTC(2026, 6, 1, 16, 0));
  assert.equal(nyLocalToUtcMs(2026, 3, 9, 8, 0), Date.UTC(2026, 2, 9, 12, 0));
  assert.equal(nyLocalToUtcMs(2026, 11, 2, 8, 0), Date.UTC(2026, 10, 2, 13, 0));
});

test('pending note at 1:28 PM CT Friday points to 3:00 PM CT', () => {
  assert.match(formatMrPendingCt(Date.UTC(2026, 11, 18, 19, 28)), /3:00 PM CST/);
});
