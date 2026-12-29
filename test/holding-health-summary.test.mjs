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
  const h = scoreHoldingHealth(g, {
    underlyingPrice: 140,
    mr: 0,
    mrResolved: { value: 0, barKey: 'x', updatedAt: Date.now() },
    dte: 400,
    alerts: [{ armed: true, symbol: 'NVDA' }],
    now: new Date(),
  });
  const tag = holdingHealthCardStatus(h);
  assert.ok(tag);
  assert.equal(tag.level, h.level);
  assert.equal(h.level, 'at_risk');
  assert.match(tag.label, /AT RISK — wait for roll window/);
  assert.match(tag.reasonLine, /^Health \d+\/100 — /);
});

test('collectHoldingsHealthSummary buckets symbols by level', () => {
  const s = collectHoldingsHealthSummary([
    { level: 'act', symbol: 'nvda', scrollId: 'holdings-grp-x' },
    { level: 'at_risk', symbol: 'amd', scrollId: 'holdings-grp-w' },
    { level: 'watch', symbol: 'tsla', scrollId: 'holdings-grp-y' },
    { level: 'good', symbol: 'aapl', scrollId: 'holdings-grp-z' },
  ]);
  assert.equal(s.counts.act, 1);
  assert.equal(s.counts.at_risk, 1);
  assert.deepEqual(s.buckets.act[0].symbol, 'NVDA');
  assert.deepEqual(s.buckets.at_risk[0].symbol, 'AMD');
});