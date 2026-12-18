import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  MR_4H_CLOSES_ET,
  MR_CLOSE_GRACE_MS,
  formatMrCandleCloseCt,
  formatMrPendingCt,
  isMrStale,
  latestClosed4hBarCloseMs,
  latestClosedUs4hBarOpenMs,
  mrBarCloseMsFromKey,
  nextUs4hBarCloseMs,
} from '../mr-4h-schedule.mjs';

test('MR_4H_CLOSES_ET matches extended-hours TradingView 4h bar ends', () => {
  assert.deepEqual(MR_4H_CLOSES_ET, [8, 12, 16, 20]);
});

test('Friday 10:00 AM CT: next close ~11:00 AM CT (12:00 ET)', () => {
  const fri10ct = tzLocalToUtcMs(2026, 12, 18, 10, 0, 'America/Chicago');
  const next = nextUs4hBarCloseMs(fri10ct);
  const label = new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Chicago', hour: 'numeric', minute: '2-digit', hour12: true,
  }).format(new Date(next));
  assert.match(label, /11:00/);
  const note = formatMrPendingCt(fri10ct);
  assert.match(note, /MR pending — next update ~/);
  assert.match(note, /11:00/);
});

test('grace window: just after 11:00 CT close, prior bar not stale until grace elapses', () => {
  const barOpen4et = tzLocalToUtcMs(2026, 12, 18, 4, 0);
  const rec = { value: 2.2, updatedAt: barOpen4et + 60000, barKey: barOpen4et };
  const eleven05ct = tzLocalToUtcMs(2026, 12, 18, 11, 5, 'America/Chicago');
  assert.equal(isMrStale(rec, eleven05ct), false);
  const afterGrace = eleven05ct + MR_CLOSE_GRACE_MS;
  assert.equal(isMrStale(rec, afterGrace), true);
});

test('fresh reading from 08–12 ET bar after close + grace', () => {
  const barOpen8et = tzLocalToUtcMs(2026, 12, 18, 8, 0);
  const rec = { value: 2.27, updatedAt: barOpen8et + 4 * 3600000 + 30000, barKey: barOpen8et };
  const eleven20ct = tzLocalToUtcMs(2026, 12, 18, 11, 20, 'America/Chicago');
  assert.equal(isMrStale(rec, eleven20ct), false);
});

test('weekend: Saturday uses Friday 20:00 ET as last close until Monday 08:00 ET', () => {
  const satNoonCt = tzLocalToUtcMs(2026, 12, 19, 12, 0, 'America/Chicago');
  const fri20et = tzLocalToUtcMs(2026, 12, 18, 20, 0);
  assert.ok(Math.abs(latestClosed4hBarCloseMs(satNoonCt) - fri20et) < 60_000);
  const mon7ct = tzLocalToUtcMs(2026, 12, 21, 7, 0, 'America/Chicago');
  const next = nextUs4hBarCloseMs(satNoonCt);
  assert.ok(next > satNoonCt);
  assert.ok(next <= mon7ct + 3600000);
});

test('formatMrCandleCloseCt shows bar CLOSE in Central (not open)', () => {
  const barOpen8et = tzLocalToUtcMs(2026, 12, 18, 8, 0);
  const label = formatMrCandleCloseCt({ barKey: barOpen8et });
  assert.match(label, /Dec 18/);
  assert.match(label, /11:00/);
});

test('mrBarCloseMsFromKey treats ET boundaries as open vs close', () => {
  const open8 = tzLocalToUtcMs(2026, 12, 18, 8, 0);
  const close12 = tzLocalToUtcMs(2026, 12, 18, 12, 0);
  assert.equal(mrBarCloseMsFromKey(open8), open8 + 4 * 3600000);
  // 12:00 ET is a bar open (12–16); closes at 16:00 ET
  assert.equal(mrBarCloseMsFromKey(close12), close12 + 4 * 3600000);
});

test('marketwatch-dev.html embeds the shared MR schedule module', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.match(dev, /MR_4H_SCHEDULE_SHARED_START/);
  assert.match(dev, /MR_4H_CLOSES_ET = \[8, 12, 16, 20\]/);
  assert.match(dev, /function isMrStaleFront\(/);
  assert.match(dev, /function formatMrCandleTimeFront\(/);
});

// Helper: local wall clock in NY or Chicago → UTC ms
function tzLocalToUtcMs(y, m, d, h, mi, timeZone = 'America/New_York') {
  let lo = Date.UTC(y, m - 1, d - 1, 0, 0);
  let hi = Date.UTC(y, m - 1, d + 1, 23, 59);
  for (let step = 0; step < 90; step++) {
    const mid = Math.floor((lo + hi) / 2);
    const p = partsInTz(mid, timeZone);
    const cmp = p.y !== y ? p.y - y : p.m !== m ? p.m - m : p.d !== d ? p.d - d : p.h !== h ? p.h - h : p.mi - mi;
    if (cmp === 0) return mid;
    if (cmp < 0) lo = mid + 1;
    else hi = mid - 1;
  }
  throw new Error('tz lookup failed');
}

function partsInTz(nowMs, timeZone) {
  const dtf = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: false,
  });
  const parts = {};
  for (const p of dtf.formatToParts(new Date(nowMs))) {
    if (p.type !== 'literal') parts[p.type] = p.value;
  }
  const hour = Number(parts.hour);
  return {
    y: Number(parts.year),
    m: Number(parts.month),
    d: Number(parts.day),
    h: hour === 24 ? 0 : hour,
    mi: Number(parts.minute),
  };
}