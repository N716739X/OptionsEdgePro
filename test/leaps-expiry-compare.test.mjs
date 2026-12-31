import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  pickLeapsByGradeCompare,
  formatLeapsCompareSummary,
  pickLeapsFallbackExpiry,
  LEAPS_OI_CLEAR_RATIO,
  noLeapsAvailabilityMessage,
  SYNTH_LEAPS_MIN_DTE,
  expiryOiRuleOutReason,
} from '../leaps-expiry-compare.mjs';

test('noLeapsAvailabilityMessage when furthest listed is below min DTE', () => {
  const msg = noLeapsAvailabilityMessage(SYNTH_LEAPS_MIN_DTE, 280);
  assert.match(msg, /366/);
  assert.match(msg, /280d/);
});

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

test('pickLeapsByGradeCompare returns no pick for empty candidates', () => {
  const { pick, compare } = pickLeapsByGradeCompare([]);
  assert.equal(pick, null);
  assert.equal(compare, null);
});

test('pickLeapsFallbackExpiry uses first loaded expiry when compare had no scores', () => {
  const chains = new Map([
    ['2029-01-19', { callChain: null, putChain: { strike: [1] } }],
    ['2028-12-15', {
      callChain: { strike: [100, 105], mid: [50, 10] },
      putChain: { strike: [90, 95], mid: [5, 8] },
    }],
  ]);
  const fb = pickLeapsFallbackExpiry(['2029-01-19', '2028-12-15'], chains);
  assert.ok(fb);
  assert.equal(fb.expiry, '2028-12-15');
  assert.equal(fb.fallback, true);
});

test('MSL compare: longer expiry thin OI on sold put loses to shorter', () => {
  const { pick, compare } = pickLeapsByGradeCompare([
    {
      expiry: '2029-06-15', dte: 897, score: 9, grade: 'B',
      legOiSum: 40,
      tradeLegOi: { call: 20, soldPut: 11, boughtPut: 9 },
    },
    {
      expiry: '2029-01-19', dte: 760, score: 7, grade: 'C',
      legOiSum: 800,
      tradeLegOi: { call: 400, soldPut: 200, boughtPut: 200 },
    },
  ], { strategy: 'msl' });
  assert.equal(pick.expiry, '2029-01-19');
  assert.equal(compare.reason, 'ruled_out_thin_oi');
  assert.equal(expiryOiRuleOutReason('msl', { call: 20, soldPut: 11, boughtPut: 9 }), 'sold put OI 11');
  const line = formatLeapsCompareSummary(compare, (e) => e);
  assert.match(line, /Jun 2029 ruled out: sold put OI 11/i);
  assert.match(line, /picked Jan 2029/i);
});

test('MSL compare: both tradeable uses higher grade (existing rule)', () => {
  const { pick, compare } = pickLeapsByGradeCompare([
    {
      expiry: '2029-01-19', dte: 1100, score: 6, grade: 'C', legOiSum: 5000,
      tradeLegOi: { call: 2000, soldPut: 2000, boughtPut: 1000 },
    },
    {
      expiry: '2028-12-15', dte: 1050, score: 8, grade: 'B', legOiSum: 400,
      tradeLegOi: { call: 200, soldPut: 100, boughtPut: 100 },
    },
  ], { strategy: 'msl' });
  assert.equal(pick.expiry, '2028-12-15');
  assert.equal(compare.reason, 'higher_grade');
  assert.equal(compare.ruledOut?.length || 0, 0);
});

test('MSL compare: both below OI floor keeps grade pick and records ruled-out legs', () => {
  const { pick, compare } = pickLeapsByGradeCompare([
    {
      expiry: '2029-06-15', dte: 897, score: 9, grade: 'B', legOiSum: 30,
      tradeLegOi: { call: 5, soldPut: 11, boughtPut: 14 },
    },
    {
      expiry: '2029-01-19', dte: 760, score: 7, grade: 'C', legOiSum: 50,
      tradeLegOi: { call: 8, soldPut: 20, boughtPut: 22 },
    },
  ], { strategy: 'msl' });
  assert.equal(pick.expiry, '2029-06-15');
  assert.equal(compare.reason, 'higher_grade');
  assert.equal(compare.ruledOut.length, 2);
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