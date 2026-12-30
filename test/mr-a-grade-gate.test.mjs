import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mrPassesBuyAGradeGate } from '../mr-a-grade-gate.mjs';

const atSupport = { price: 101, sma200: null, support: 100 };
const notAtSupport = { price: 110, sma200: 200, support: 100 };

test('A-grade MR gate: required cases', () => {
  assert.equal(mrPassesBuyAGradeGate(-1.6, atSupport.price, atSupport.sma200, atSupport.support), true);
  assert.equal(
    mrPassesBuyAGradeGate(-1.6, notAtSupport.price, notAtSupport.sma200, notAtSupport.support),
    false,
  );
  assert.equal(mrPassesBuyAGradeGate(-2.1, notAtSupport.price, notAtSupport.sma200, notAtSupport.support), true);
  assert.equal(mrPassesBuyAGradeGate(-1.4, atSupport.price, atSupport.sma200, atSupport.support), false);
});

test('A-grade MR gate: unset MR', () => {
  assert.equal(mrPassesBuyAGradeGate(null, 100, 99, null), null);
});