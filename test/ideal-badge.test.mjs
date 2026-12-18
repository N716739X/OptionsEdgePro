import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  CC_MIN_OTM_PCT,
  ccParts,
  ccStrikeTooClose,
  ccUpDayPass,
  gradeFromParts,
  isMrStale,
  latestClosedUs4hBarOpenMs,
  liveMrScore,
  mrActionLabel,
  structureBadgeBand,
} from '../worker.js';

test('IDEAL badge requires grade A and ENTRY READY — not structure-only', () => {
  const strongWait = structureBadgeBand({
    structScore: 6, structTotal: 6, grade: 'B', action: 'WAIT FOR MR', score: 8, total: 8,
  });
  assert.equal(strongWait.cls, 'badge-watch');
  assert.equal(strongWait.txt.includes('IDEAL'), false);

  const ready = structureBadgeBand({
    structScore: 6, structTotal: 6, grade: 'A', action: 'ENTRY READY', score: 8, total: 8,
  });
  assert.equal(ready.cls, 'badge-ideal');
  assert.match(ready.txt, /IDEAL/);
});

test('stale MR → WAIT FOR MR and no IDEAL badge', () => {
  const friMorning = chicagoLocalToUtcMs(2025, 12, 12, 10, 0);
  const thuAfternoonOpen = chicagoLocalToUtcMs(2025, 12, 11, 16, 0, 'America/New_York');
  const rec = { value: 2.06, updatedAt: thuAfternoonOpen + 60000, barKey: thuAfternoonOpen };
  assert.equal(isMrStale(rec, friMorning), true);
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.06, direction: 'call',
    mrRecord: rec, nowMs: friMorning,
  });
  assert.equal(folded.action, 'WAIT FOR MR');
  const graded = gradeFromParts(ccParts({
    mrPass: false, resist: true, earn: true, dte: true,
  }), false, ['B']);
  const badge = structureBadgeBand({
    structScore: 6, structTotal: 6, grade: graded.grade, action: folded.action,
    score: graded.score, total: graded.total,
  });
  assert.notEqual(badge.cls, 'badge-ideal');
});

test('CC down day → WAIT FOR MR and no IDEAL', () => {
  assert.equal(ccUpDayPass(-0.2), false);
  const now = Date.now();
  const rec = { value: 2.5, updatedAt: now, barKey: latestClosedUs4hBarOpenMs(now) };
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.5, direction: 'call',
    mrRecord: rec, nowMs: now,
    entryBlocked: { upDayFail: true, strikeTooClose: false },
  });
  assert.equal(folded.action, 'WAIT FOR MR');
  const graded = gradeFromParts(ccParts({
    mrPass: true, resist: true, earn: true, dte: true,
  }), true, ['B']);
  assert.equal(graded.grade, 'B');
  const badge = structureBadgeBand({
    structScore: 6, structTotal: 6, grade: graded.grade, action: folded.action,
    score: graded.score, total: graded.total,
  });
  assert.equal(badge.cls, 'badge-watch');
});

test('too-close CC strike → WAIT FOR MR and no IDEAL', () => {
  assert.equal(ccStrikeTooClose(101, 100), true);
  assert.equal(CC_MIN_OTM_PCT, 0.02);
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.5, direction: 'call',
    mrRecord: { value: 2.5, updatedAt: Date.now(), barKey: latestClosedUs4hBarOpenMs() },
    entryBlocked: { upDayFail: false, strikeTooClose: true },
  });
  assert.equal(folded.action, 'WAIT FOR MR');
  const badge = structureBadgeBand({
    structScore: 6, structTotal: 6, grade: 'B', action: folded.action,
  });
  assert.notEqual(badge.cls, 'badge-ideal');
});

test('all pass → ENTRY READY and IDEAL badge', () => {
  const monAfterFirstClose = chicagoLocalToUtcMs(2025, 12, 15, 13, 0);
  const monMorningOpen = chicagoLocalToUtcMs(2025, 12, 15, 8, 0, 'America/New_York');
  const rec = { value: 2.1, updatedAt: monAfterFirstClose, barKey: monMorningOpen };
  assert.equal(isMrStale(rec, monAfterFirstClose), false);
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.1, direction: 'call',
    mrRecord: rec, nowMs: monAfterFirstClose,
    entryBlocked: { upDayFail: false, strikeTooClose: false },
  });
  assert.equal(folded.action, 'ENTRY READY');
  const graded = gradeFromParts(ccParts({
    mrPass: true, resist: true, earn: true, dte: true,
  }), true, []);
  assert.equal(graded.grade, 'A');
  const badge = structureBadgeBand({
    structScore: 6, structTotal: 6, grade: graded.grade, action: folded.action,
    score: graded.score, total: graded.total,
  });
  assert.equal(badge.cls, 'badge-ideal');
  assert.equal(
    mrActionLabel({
      structureStrong: true,
      mrPass: true,
      hasMr: true,
      mrStale: false,
      entryBlocked: false,
    }),
    'ENTRY READY',
  );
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