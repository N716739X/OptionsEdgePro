import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  computeSlVsMslVerdict,
  EXTRA_COST_RATIO_MSL,
} from '../sl-vs-msl-verdict.mjs';

test('MSL wins when extra cost is small vs max-loss saved', () => {
  const v = computeSlVsMslVerdict({
    slNetDebit100: 1200,
    mslNetDebit100: 1500,
    slMaxLoss100: 20000,
    mslMaxLoss100: 8000,
    slBreakeven: 48,
    mslBreakeven: 49,
    slMargin100: 12000,
    mslMargin100: 3500,
  });
  assert.equal(v.winner, 'msl');
  assert.match(v.headline, /MSL is better/i);
  assert.match(v.summaryLine, /worst-case loss/i);
  assert.ok(v.bullets.length >= 1);
  assert.equal(v.footer, 'Educational tool — Not advice.');
});

test('SL wins when MSL premium is high and breakeven worse', () => {
  const v = computeSlVsMslVerdict({
    slNetDebit100: 1000,
    mslNetDebit100: 5500,
    slMaxLoss100: 15000,
    mslMaxLoss100: 10000,
    slBreakeven: 40,
    mslBreakeven: 45,
    slMargin100: 9000,
    mslMargin100: 4000,
  });
  assert.equal(v.winner, 'sl');
  assert.match(v.headline, /SL is better/i);
  assert.ok(v.bullets.some((b) => /breakeven/i.test(b)));
});

test('close call when trade-offs balance', () => {
  const v = computeSlVsMslVerdict({
    slNetDebit100: 2000,
    mslNetDebit100: 2800,
    slMaxLoss100: 10000,
    mslMaxLoss100: 8200,
    slBreakeven: 50,
    mslBreakeven: 53,
    slMargin100: 7000,
    mslMargin100: 5500,
  });
  assert.equal(v.winner, 'close');
  assert.match(v.headline, /Close call/i);
});

test('missing cost data returns incomplete gracefully', () => {
  const v = computeSlVsMslVerdict({
    slMaxLoss100: 10000,
    mslMaxLoss100: 5000,
  });
  assert.equal(v.winner, 'incomplete');
  assert.ok(v.summaryLine.length > 0);
  assert.equal(EXTRA_COST_RATIO_MSL, 0.4);
});