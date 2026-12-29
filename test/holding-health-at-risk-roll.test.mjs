import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scoreHoldingHealth, holdingHealthCardStatus, lauraRollWindowOpenForHoldings } from '../holding-health.mjs';

function nvdaSlGroup() {
  return {
    strategy: 'SL',
    symbol: 'NVDA',
    callStrike: 140,
    putStrike: 165,
    strike: 140,
    expiry: '2029-01-19',
    legs: [
      {
        position: {
          type: 'option',
          option: { right: 'call', strike: 140 },
          units: 1,
          price: 50,
          avgCost: 48,
        },
        units: 1,
      },
      {
        position: {
          type: 'option',
          option: { right: 'put', strike: 165 },
          units: -1,
          price: 8,
          avgCost: 10,
        },
        units: -1,
      },
    ],
  };
}

test('NVDA-like SL: stressed, MR +0.8 — at risk not need action', () => {
  const g = nvdaSlGroup();
  const ctx = {
    underlyingPrice: 142.79,
    mr: 0.8,
    mrResolved: { value: 0.8, barKey: '2026-01-01', updatedAt: Date.now() },
    dte: 800,
    alerts: [{ armed: true, symbol: 'NVDA' }],
    now: new Date(),
  };
  assert.equal(lauraRollWindowOpenForHoldings(ctx), false);
  const h = scoreHoldingHealth(g, ctx);
  assert.equal(h.level, 'at_risk');
  const tag = holdingHealthCardStatus(h);
  assert.equal(tag.level, 'at_risk');
  assert.match(tag.label, /AT RISK — wait for roll window/);
  assert.match(tag.reasonLine, /Laura waits for MR ≤ −2 or a buy divergence/);
});

test('same NVDA SL with MR -2.1 — roll window open => need action', () => {
  const g = nvdaSlGroup();
  const ctx = {
    underlyingPrice: 142.79,
    mr: -2.1,
    mrResolved: { value: -2.1, barKey: '2026-01-02', updatedAt: Date.now() },
    dte: 800,
    alerts: [{ armed: true, symbol: 'NVDA' }],
    now: new Date(),
  };
  assert.equal(lauraRollWindowOpenForHoldings(ctx), true);
  const h = scoreHoldingHealth(g, ctx);
  assert.equal(h.level, 'act');
  const tag = holdingHealthCardStatus(h);
  assert.equal(tag.level, 'act');
  assert.equal(tag.label, 'NEEDS ACTION');
});