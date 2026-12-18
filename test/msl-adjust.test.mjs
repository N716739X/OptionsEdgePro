import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  mslAdjustRuleThresholds,
  mslCallRollConservative,
  mslPriceConfluence,
  mslPutRollConservative,
  mslRollWindowState,
  pickMslRollStar,
} from '../worker.js';

test('roll window opens only on MR <= -2 or buy divergence, not SMA alone', () => {
  const atSma = mslRollWindowState({ mr: 0, buyDivConfirmed: false, price: 90, sma200: 100, support: 80, shortStrike: 70 });
  assert.equal(atSma.open, false);
  assert.equal(atSma.cls, 'wait');

  const deep = mslRollWindowState({ mr: -2.1, buyDivConfirmed: false, price: 120, sma200: 100, support: 80, shortStrike: 70 });
  assert.equal(deep.open, true);
  assert.equal(deep.cls, 'open');

  const div = mslRollWindowState({ mr: 0, buyDivConfirmed: true, price: 120, sma200: 100, support: 80, shortStrike: 70 });
  assert.equal(div.open, true);

  const close = mslRollWindowState({ mr: -1.6, buyDivConfirmed: false, price: 120, sma200: 100, support: 80, shortStrike: 70 });
  assert.equal(close.cls, 'close');
  assert.equal(close.shortLabel, '−1.5 to −2');
});

test('confluence detects price at or below SMA or support', () => {
  assert.equal(mslPriceConfluence(99, 100, 80), true);
  assert.equal(mslPriceConfluence(79, 100, 80), true);
  assert.equal(mslPriceConfluence(90, 80, 85), false);
});

test('relaxed Laura thresholds only when MR <= -2 with confluence', () => {
  assert.deepEqual(mslAdjustRuleThresholds(-2, true), { callMax: 0.33, putMin: 0.55, relaxed: true });
  assert.deepEqual(mslAdjustRuleThresholds(-2, false), { callMax: 0.30, putMin: 0.60, relaxed: false });
  assert.deepEqual(mslAdjustRuleThresholds(-1.5, true), { callMax: 0.30, putMin: 0.60, relaxed: false });
});

test('conservative roll pricing: call credit is negative debit', () => {
  assert.ok(mslCallRollConservative(1, 2) < 0);
  assert.ok(mslPutRollConservative(3, 1) > 0);
});

test('pickMslRollStar chooses nearest OI>=100 pass, tiebreak cheaper debit', () => {
  const cands = [
    { strike: 48, viable: true, oi: 500, pct: 25, width: 4, amount: 1 },
    { strike: 49, viable: true, oi: 150, pct: 20, width: 3, amount: 0.6 },
    { strike: 47, viable: true, oi: 200, pct: 10, width: 5, amount: 0.5 },
  ];
  const star = pickMslRollStar(cands, 'call');
  assert.equal(star.strike, 49);
  assert.equal(pickMslRollStar([{ strike: 40, viable: true, oi: 10, pct: 5 }], 'call'), null);
});