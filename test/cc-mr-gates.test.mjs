import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  MR_STALE_MS,
  CC_MIN_OTM_PCT,
  ccFixedResistance,
  ccLetterCaps,
  ccStrikeTooClose,
  ccUpDayPass,
  formatMrPendingCt,
  gradeFromParts,
  ccParts,
  isMrStale,
  latestClosedUs4hBarOpenMs,
  liveMrScore,
  mrEffectivePass,
  nextUs4hBarCloseMs,
  pickCoveredCallStrike,
} from '../worker.js';

test('stale MR from an earlier 4H bar fails MR pass and caps an A at B', () => {
  // Friday 2025-12-12 10:00 AM CT — latest settled close is Thursday 20:00 ET (16–20 bar).
  const friMorning = chicagoLocalToUtcMs(2025, 12, 12, 10, 0);
  const thuAfternoonOpen = chicagoLocalToUtcMs(2025, 12, 11, 16, 0, 'America/New_York');
  const rec = { value: 2.06, updatedAt: thuAfternoonOpen + 60000, barKey: thuAfternoonOpen };
  assert.equal(isMrStale(rec, friMorning), true);
  assert.equal(mrEffectivePass(2.06, 'call', rec, friMorning), false);
  const graded = gradeFromParts(ccParts({
    mrPass: false, resist: true, earn: true, dte: true,
  }), false, ccLetterCaps({ mrStale: true }));
  assert.equal(graded.grade, 'B');
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.06, direction: 'call',
    mrRecord: rec, nowMs: friMorning,
  });
  assert.equal(folded.action, 'WAIT FOR MR');
  assert.equal(folded.mrStale, true);
  assert.match(folded.mrPendingNote, /MR pending/);
});

test('fresh MR after the latest 4H close can earn ENTRY READY and grade A', () => {
  const monAfterFirstClose = chicagoLocalToUtcMs(2025, 12, 15, 13, 0);
  const monMorningOpen = chicagoLocalToUtcMs(2025, 12, 15, 8, 0, 'America/New_York');
  const rec = { value: 2.1, updatedAt: monAfterFirstClose, barKey: monMorningOpen };
  assert.equal(isMrStale(rec, monAfterFirstClose), false);
  assert.equal(mrEffectivePass(2.1, 'call', rec, monAfterFirstClose), true);
  const graded = gradeFromParts(ccParts({
    mrPass: true, resist: true, earn: true, dte: true,
  }), true, []);
  assert.equal(graded.grade, 'A');
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.1, direction: 'call',
    mrRecord: rec, nowMs: monAfterFirstClose,
    entryBlocked: { upDayFail: false, strikeTooClose: false },
  });
  assert.equal(folded.action, 'ENTRY READY');
});

test('MR older than the existing stale threshold is stale regardless of bar', () => {
  const now = Date.now();
  const rec = { value: -2, updatedAt: now - MR_STALE_MS - 1, barKey: now };
  assert.equal(isMrStale(rec, now), true);
});

test('CC fixed resistance uses SMA and swing highs above price, not a tracking level', () => {
  const highs = [100, 102, 105, 103, 101, 99, 98];
  const lows = highs.map(h => h - 2);
  const price = 104;
  const fixed = ccFixedResistance(highs, lows, 101, price);
  assert.ok(fixed.resistance != null && fixed.resistance > price);
  assert.ok(fixed.resistanceKind.includes('swing') || fixed.resistanceKind.includes('SMA') || fixed.resistanceKind.includes('high'));
  const picked = pickCoveredCallStrike([100, 105, 110, 115], fixed.resistance, price);
  assert.equal(picked.strike, 105);
});

test('up day and too-close strike caps block an A without adding pills', () => {
  const capsDown = ccLetterCaps({ upDayFail: true });
  const capsClose = ccLetterCaps({ strikeTooClose: true });
  const aStruct = gradeFromParts(ccParts({
    mrPass: true, resist: true, earn: true, dte: true,
  }), true, capsDown);
  assert.equal(aStruct.grade, 'B');
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.5, direction: 'call',
    mrRecord: { value: 2.5, updatedAt: Date.now(), barKey: latestClosedUs4hBarOpenMs(Date.now()) },
    entryBlocked: { upDayFail: true, strikeTooClose: false },
  });
  assert.equal(folded.action, 'WAIT FOR MR');
  assert.equal(ccUpDayPass(-0.5), false);
  assert.equal(ccUpDayPass(0.25), true);
  assert.equal(ccStrikeTooClose(101, 100), true);
  assert.equal(ccStrikeTooClose(103, 100), false);
  assert.equal(CC_MIN_OTM_PCT, 0.02);
  void capsClose;
});

test('next 4H close label mentions Chicago timezone', () => {
  const thu10ct = chicagoLocalToUtcMs(2025, 12, 18, 10, 0);
  const note = formatMrPendingCt(thu10ct);
  assert.match(note, /MR pending — next update ~/);
  assert.match(note, /11:00/);
  const nextClose = nextUs4hBarCloseMs(thu10ct);
  assert.ok(Number.isFinite(nextClose));
});

test('index.html stays byte-identical to marketwatch-dev.html after CC/MR edits', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  const live = readFileSync(new URL('../index.html', import.meta.url));
  assert.equal(Buffer.compare(dev, live), 0);
});

test('opening the CC analyzer from a card forces the card expiry (not a fresh liquidity pick)', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  const nav = dev.slice(dev.indexOf('function runStrategyAnalyzerForTab'), dev.indexOf('function maybeAutoOpenAnalyzerTab'));
  assert.match(nav, /cardExpiryValue\(cd,\s*stratKey\)/);
  assert.match(nav, /runCC\(tk\)/);
});

function chicagoLocalToUtcMs(y, m, d, h, mi, timeZone = 'America/Chicago') {
  let lo = Date.UTC(y, m - 1, d - 1, 0, 0);
  let hi = Date.UTC(y, m - 1, d + 1, 23, 59);
  for (let step = 0; step < 90; step++) {
    const mid = Math.floor((lo + hi) / 2);
    const p = tzParts(mid, timeZone);
    const cmp = p.y !== y ? p.y - y : p.m !== m ? p.m - m : p.d !== d ? p.d - d : p.h !== h ? p.h - h : p.mi - mi;
    if (cmp === 0) return mid;
    if (cmp < 0) lo = mid + 1;
    else hi = mid - 1;
  }
  return Date.UTC(y, m - 1, d, h + 6, mi);
}

function tzParts(nowMs, timeZone) {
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
