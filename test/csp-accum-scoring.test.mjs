import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  accumulationDtePass,
  accumulationDtePillDetail,
  cspPutEarningsPass,
  cspPutEarningsPillDetail,
} from '../csp-accum-scoring.mjs';

test('accumulation DTE pass 30–90 only', () => {
  assert.equal(accumulationDtePass(29), false);
  assert.equal(accumulationDtePass(30), true);
  assert.equal(accumulationDtePass(33), true);
  assert.equal(accumulationDtePass(45), true);
  assert.equal(accumulationDtePass(46), true);
  assert.equal(accumulationDtePass(90), true);
  assert.equal(accumulationDtePass(91), false);
  assert.equal(accumulationDtePass(null), null);
});

test('accumulation DTE detail mild plus for 46–90', () => {
  assert.doesNotMatch(accumulationDtePillDetail(33), /mild plus/i);
  assert.match(accumulationDtePillDetail(46), /mild plus/i);
  assert.match(accumulationDtePillDetail(90), /mild plus/i);
});

test('accumulation earnings always passes when date known', () => {
  assert.equal(cspPutEarningsPass(true, true), true);
  assert.equal(cspPutEarningsPass(false, true), true);
  assert.equal(cspPutEarningsPass(null, true), null);
  assert.equal(cspPutEarningsPass(true, false), false);
  assert.equal(cspPutEarningsPass(false, false), true);
});

test('accumulation earnings pill detail', () => {
  assert.match(cspPutEarningsPillDetail(false, true), /After earnings OK/i);
  assert.match(cspPutEarningsPillDetail(true, true), /Through earnings OK/i);
  assert.equal(cspPutEarningsPillDetail(null, true), '⚠ Verify — no date');
});