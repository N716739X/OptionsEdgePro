import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  pickLeapsByGradeCompare,
  formatLeapsCompareSummary,
  LEAPS_OI_CLEAR_RATIO,
} from '../leaps-expiry-compare.mjs';

test('pickLeapsByGradeCompare: higher score wins', () => {
  const { pick, compare } = pickLeapsByGradeCompare([
    { expiry: '2029-01-19', dte: 1100, score: 6, grade: 'C', legOiSum: 5000 },
    { expiry: '2028-12-15', dte: 1050, score: 8, grade: 'B', legOiSum: 400 },
  ]);
  assert.equal(pick.expiry, '2028-12-15');
  assert.equal(compare.reason, 'higher_grade');
});

test('pickLeapsByGradeCompare: tie within 1pt + clear OI prefers higher leg OI', () => {
  const { pick, compare } = pickLeapsByGradeCompare([
    { expiry: '2029-01-19', dte: 1100, score: 8, grade: 'B', legOiSum: 410 },
    { expiry: '2028-12-15', dte: 1050, score: 7.5, grade: 'B', legOiSum: 2340 },
  ]);
  assert.equal(pick.expiry, '2028-12-15');
  assert.equal(compare.reason, 'similar_grade_more_oi');
  assert.ok(2340 >= 410 * LEAPS_OI_CLEAR_RATIO);
});

test('pickLeapsByGradeCompare: tie without clear OI prefers longer expiry', () => {
  const { pick, compare } = pickLeapsByGradeCompare([
    { expiry: '2029-01-19', dte: 1100, score: 8, grade: 'B', legOiSum: 600 },
    { expiry: '2028-12-15', dte: 1050, score: 8, grade: 'B', legOiSum: 500 },
  ]);
  assert.equal(pick.expiry, '2029-01-19');
  assert.equal(compare.reason, 'similar_grade_longer');
});

test('formatLeapsCompareSummary mentions reason', () => {
  const compare = {
    candidates: [
      { expiry: '2029-01-19', dte: 1100, score: 8, grade: 'B', legOiSum: 410 },
      { expiry: '2028-12-15', dte: 1050, score: 7.5, grade: 'B', legOiSum: 2340 },
    ],
    pick: { expiry: '2028-12-15' },
    reason: 'similar_grade_more_oi',
  };
  const line = formatLeapsCompareSummary(compare, (e) => e);
  assert.match(line, /Compared.*picked.*more open interest/i);
});