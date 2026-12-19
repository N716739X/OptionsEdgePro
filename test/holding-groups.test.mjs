import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  autoGroupKey,
  applyHoldingGroupOverrides,
  normalizeOverridesPayload,
} from '../holding-groups.mjs';
import { groupHoldingsByStrategy } from '../holding-strategies.mjs';

function leg(id, symbol, type, units, opt) {
  return {
    id,
    accountId: 'a1',
    symbol,
    qty: Math.abs(units),
    units,
    avgCost: 10,
    type,
    option: opt || null,
  };
}

test('dissolved auto group shows legs as ungrouped without re-forming', () => {
  const holdings = [
    leg('c', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
    leg('p', 'PLTR', 'option', -1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
  ];
  const auto = groupHoldingsByStrategy(holdings);
  assert.equal(auto.groups.length, 1);
  const key = autoGroupKey(auto.groups[0]);
  const merged = applyHoldingGroupOverrides(holdings, { dissolvedAutoKeys: [key] });
  assert.equal(merged.groups.length, 0);
  assert.equal(merged.ungrouped.length, 2);
});

test('manual group consumes legs from auto matcher', () => {
  const holdings = [
    leg('c', 'PLTR', 'option', 1, { strike: 115, expiry: '2029-01-19', right: 'call' }),
    leg('sp', 'PLTR', 'option', -1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
    leg('bp', 'PLTR', 'option', 2, { strike: 115, expiry: '2029-01-19', right: 'put' }),
  ];
  const manualId = 'mg-1';
  const merged = applyHoldingGroupOverrides(holdings, {
    manualGroups: [{
      id: manualId,
      strategy: 'SL',
      symbol: 'PLTR',
      accountId: 'a1',
      legs: [{ id: 'c', units: 1 }, { id: 'sp', units: -1 }],
    }],
  });
  assert.equal(merged.groups.length, 1);
  assert.equal(merged.groups[0].manual, true);
  assert.equal(merged.groups[0].strategy, 'SL');
  assert.equal(merged.ungrouped.length, 1);
  assert.equal(merged.ungrouped[0].units, 2);
});