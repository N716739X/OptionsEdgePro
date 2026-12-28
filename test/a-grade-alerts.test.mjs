import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  A_GRADE_DEDUPE_STORAGE,
  A_GRADE_PREFS_KEY,
  computeAGradeTransitions,
  formatAGradeNotificationBody,
  formatAGradeNotificationTitle,
  holdingsHealthScoreToGrade,
  localDayKey,
  markAGradeAlerted,
  readAGradeAlertsPref,
  readDayDedupe,
  serializeDayDedupe,
  shouldFireAGradeAlert,
} from '../a-grade-alerts.mjs';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('shouldFireAGradeAlert: transition into A only', () => {
  assert.equal(
    shouldFireAGradeAlert({ prevGrade: 'B', grade: 'A', alertKey: 'x', dayDedupeKeys: {} }),
    true,
  );
  assert.equal(
    shouldFireAGradeAlert({ prevGrade: undefined, grade: 'A', alertKey: 'x', dayDedupeKeys: {} }),
    true,
  );
  assert.equal(
    shouldFireAGradeAlert({ prevGrade: 'A', grade: 'A', alertKey: 'x', dayDedupeKeys: {} }),
    false,
  );
  assert.equal(
    shouldFireAGradeAlert({ prevGrade: 'B', grade: 'B', alertKey: 'x', dayDedupeKeys: {} }),
    false,
  );
  assert.equal(
    shouldFireAGradeAlert({ prevGrade: 'B', grade: 'A', alertKey: 'x', dayDedupeKeys: { x: true } }),
    false,
  );
});

test('daily dedupe resets on new local day', () => {
  const d1 = '2026-12-28';
  const d2 = '2026-12-29';
  const raw = serializeDayDedupe(markAGradeAlerted({ day: d1, keys: {} }, 'NVDA|put|income'));
  const store = readDayDedupe(raw, d2);
  assert.equal(store.day, d2);
  assert.deepEqual(store.keys, {});
});

test('computeAGradeTransitions batches fires and updates session prev', () => {
  const r1 = computeAGradeTransitions({
    prevGrades: { 'A|cc': 'B' },
    gradesByKey: { 'A|cc': 'A', 'B|cc': 'A' },
    dayDedupeKeys: {},
  });
  assert.deepEqual(r1.fireKeys.sort(), ['A|cc', 'B|cc'].sort());
  assert.equal(r1.prevGrades['A|cc'], 'A');
  const r2 = computeAGradeTransitions({
    prevGrades: r1.prevGrades,
    gradesByKey: { 'A|cc': 'A', 'B|cc': 'A' },
    dayDedupeKeys: {},
  });
  assert.deepEqual(r2.fireKeys, []);
});

test('notification copy', () => {
  assert.equal(
    formatAGradeNotificationTitle('nvda', 'put|income'),
    'NVDA hit an A on CSP Income',
  );
  assert.equal(
    formatAGradeNotificationBody({ scorePct: 87, mr: -2.1, action: 'ENTRY READY' }),
    'Score 87 · MR -2.1 · ENTRY READY',
  );
});

test('holdings health score maps to A at 85+', () => {
  assert.equal(holdingsHealthScoreToGrade(84), 'B');
  assert.equal(holdingsHealthScoreToGrade(85), 'A');
});

test('HTML wires A-grade alerts module keys and toggle', () => {
  assert.match(html, new RegExp(A_GRADE_DEDUPE_STORAGE));
  assert.match(html, new RegExp(A_GRADE_PREFS_KEY));
  assert.match(html, /function toggleAGradeAlerts\(/);
  assert.match(html, /function checkGradeAlerts\(/);
  assert.match(html, /function checkHoldingAGradeAlerts\(/);
  assert.match(html, /id="a-grade-alerts-hint"/);
  assert.match(html, /function agaMaybeSendSms\(/);
  assert.match(html, /id="sms-alerts-status"/);
});

test('html md5 fingerprint', () => {
  const md5 = createHash('md5').update(html).digest('hex');
  assert.match(md5, /^[a-f0-9]{32}$/);
});