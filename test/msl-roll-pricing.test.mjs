import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  annotateRollCandidatePricing,
  classifyCallDebitPct,
  classifyPutCreditPct,
  isLeapsDte,
  mslAdjustRuleThresholds,
  mslPutRollUpTimingOpen,
  pickMslRollStar,
} from '../msl-roll-pricing.mjs';

test('put credit boundaries (49/50/55/60/70%)', () => {
  assert.equal(classifyPutCreditPct(49), 'fail');
  assert.equal(classifyPutCreditPct(50), 'amber');
  assert.equal(classifyPutCreditPct(54.9), 'amber');
  assert.equal(classifyPutCreditPct(55), 'pass');
  assert.equal(classifyPutCreditPct(60), 'pass');
  assert.equal(classifyPutCreditPct(70), 'pass');
  assert.equal(classifyPutCreditPct(0.55), 'pass');
  assert.equal(classifyPutCreditPct(0.49), 'fail');
});

test('call debit boundaries non-LEAPS (30/32/35/36%)', () => {
  assert.equal(classifyCallDebitPct(30), 'pass');
  assert.equal(classifyCallDebitPct(31), 'amber');
  assert.equal(classifyCallDebitPct(35), 'amber');
  assert.equal(classifyCallDebitPct(36), 'fail');
  assert.equal(classifyCallDebitPct(0.30, { isLeaps: false }), 'pass');
  assert.equal(classifyCallDebitPct(0.36, { isLeaps: false }), 'fail');
});

test('call debit boundaries LEAPS (32/35/36%)', () => {
  assert.equal(classifyCallDebitPct(32, { isLeaps: true }), 'pass');
  assert.equal(classifyCallDebitPct(33, { isLeaps: true }), 'amber');
  assert.equal(classifyCallDebitPct(35, { isLeaps: true }), 'amber');
  assert.equal(classifyCallDebitPct(36, { isLeaps: true }), 'fail');
  assert.equal(isLeapsDte(364), false);
  assert.equal(isLeapsDte(365), true);
});

test('annotateRollCandidatePricing sets viable on pass only', () => {
  const c = { strike: 50, amount: 3, oi: 200 };
  annotateRollCandidatePricing(c, { leg: 'put', width: 5, dte: 400 });
  assert.equal(c.pricingTier, 'pass');
  assert.equal(c.viable, true);
  const c2 = { strike: 50, amount: 2.5, oi: 200 };
  annotateRollCandidatePricing(c2, { leg: 'put', width: 5, dte: 400 });
  assert.equal(c2.pricingTier, 'amber');
  assert.equal(c2.viable, false);
});

test('pickMslRollStar ignores amber tiers', () => {
  const star = pickMslRollStar([
    { strike: 48, viable: false, pricingTier: 'amber', oi: 500, pct: 52 },
    { strike: 47, viable: true, pricingTier: 'pass', oi: 200, pct: 60 },
  ], 'put');
  assert.equal(star.strike, 47);
});

test('mslAdjustRuleThresholds no longer relaxes on confluence', () => {
  assert.deepEqual(mslAdjustRuleThresholds(-2, true), { callMax: 0.30, putMin: 0.55, relaxed: false });
});

test('put roll up timing uses up day or resistance', () => {
  assert.equal(mslPutRollUpTimingOpen({ change: 0.5, price: 100, resistance: 120 }), true);
  assert.equal(mslPutRollUpTimingOpen({ change: -1, price: 119, resistance: 120 }), true);
  assert.equal(mslPutRollUpTimingOpen({ change: -1, price: 100, resistance: 120 }), false);
});