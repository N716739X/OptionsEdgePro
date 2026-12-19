import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildHoldingAlertModalPlan } from '../holding-alert-modal.mjs';
import { lauraHoldingAlertPresets } from '../holding-manage.mjs';

const TSLA_MSL = {
  strategy: 'MSL',
  symbol: 'TSLA',
  soldPutStrike: 240,
  boughtPutStrike: 300,
  callStrike: 400,
  legs: [
    { id: 'lc', units: 1, position: { id: 'lc', type: 'option', units: 1, option: { right: 'call', strike: 400, expiry: '2028-01-01' } } },
    { id: 'sp', units: -1, position: { id: 'sp', type: 'option', units: -1, option: { right: 'put', strike: 240, expiry: '2028-01-01' } } },
    { id: 'bp', units: 1, position: { id: 'bp', type: 'option', units: 1, option: { right: 'put', strike: 300, expiry: '2028-01-01' } } },
  ],
};

test('alert modal plan marks existing Laura alerts as on', () => {
  const existing = [{ type: 'mr_minus_2', symbol: 'TSLA', positionId: null, params: {} }];
  const plan = buildHoldingAlertModalPlan({
    symbol: 'TSLA',
    group: TSLA_MSL,
    spot: 320,
    existingAlerts: existing,
  });
  const mr = plan.laura.find((r) => r.body.type === 'mr_minus_2');
  assert.ok(mr);
  assert.equal(mr.alreadyActive, true);
  assert.equal(mr.disabled, true);
});

test('plain stock modal offers MR and price safety only', () => {
  const plan = buildHoldingAlertModalPlan({
    symbol: 'NVDA',
    position: { id: 's1', type: 'stock', units: 200, symbol: 'NVDA' },
    spot: 140,
    existingAlerts: [],
  });
  assert.equal(plan.strategy, 'Stock');
  assert.ok(plan.laura.some((r) => r.body.type === 'mr_plus_2'));
  assert.ok(plan.safety.some((r) => r.body.type === 'price_above'));
  assert.equal(plan.laura.length, 2);
});

test('CC Laura plan can include breakeven when premium known', () => {
  const cc = {
    strategy: 'CC',
    symbol: 'AAPL',
    callStrike: 200,
    legs: [{
      id: 'sc',
      units: -1,
      position: { id: 'sc', type: 'option', units: -1, avgCost: 4.5, option: { right: 'call', strike: 200 } },
    }],
  };
  const presets = lauraHoldingAlertPresets(cc);
  assert.ok(presets.some((p) => p.kind === 'laura' && p.body.type === 'price_above'));
});