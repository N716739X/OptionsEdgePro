import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  collectHoldingsHealthSummary,
  holdingHealthCardStatus,
  scoreHoldingHealth,
} from '../holding-health.mjs';

test('holdingHealthCardStatus matches score level and top reason', () => {
  const g = {
    strategy: 'SL',
    symbol: 'NVDA',
    putStrike: 165,
    expiry: '2027-06-18',
    legs: [{ position: { type: 'option', option: { right: 'put', strike: 165 }, units: -1 }, units: -1 }],
  };
  const h = scoreHoldingHealth(g, { underlyingPrice: 140, mr: 0, dte: 400, alerts: [{ armed: true, symbol: 'NVDA' }] });
  const tag = holdingHealthCardStatus(h);
  assert.ok(tag);
  assert.equal(tag.level, h.level);
  assert.notEqual(h.level, 'good');
  assert.match(tag.label, /NEEDS ACTION|WATCH/);
  assert.match(tag.reasonLine, /^Health \d+\/100 — /);
});

test('collectHoldingsHealthSummary buckets symbols by level', () => {
  const s = collectHoldingsHealthSummary([
    { level: 'act', symbol: 'nvda', scrollId: 'holdings-grp-x' },
    { level: 'watch', symbol: 'tsla', scrollId: 'holdings-grp-y' },
    { level: 'good', symbol: 'aapl', scrollId: 'holdings-grp-z' },
  ]);
  assert.equal(s.counts.act, 1);
  assert.deepEqual(s.buckets.act[0].symbol, 'NVDA');
});