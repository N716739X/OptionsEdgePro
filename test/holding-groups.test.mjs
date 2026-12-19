import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  autoGroupKey,
  applyHoldingGroupOverrides,
  assertLegConservation,
  collapseLegsForDisplay,
  legFingerprint,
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

test('every broker leg is accounted for across groups and ungrouped', () => {
  const holdings = [
    leg('p115a', 'PLTR', 'option', -1, { strike: 115, expiry: '2029-01-19', right: 'put' }),
    leg('p115b', 'PLTR', 'option', -1, { strike: 115, expiry: '2029-01-19', right: 'put' }),
    leg('p140', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
    leg('c140', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
  ];
  const merged = applyHoldingGroupOverrides(holdings, {
    manualGroups: [{
      id: 'mg-pltr',
      strategy: 'MSL',
      symbol: 'PLTR',
      accountId: 'a1',
      legs: [
        { id: 'p115a', units: -1, fingerprint: legFingerprint(holdings[0]) },
        { id: 'p115b', units: -1, fingerprint: legFingerprint(holdings[1]) },
        { id: 'p140', units: 1, fingerprint: legFingerprint(holdings[2]) },
        { id: 'c140', units: 1, fingerprint: legFingerprint(holdings[3]) },
      ],
    }],
  });
  assert.equal(assertLegConservation(holdings, merged).ok, true);
  const manual = merged.groups.find((g) => g.manual && g.strategy === 'MSL');
  assert.ok(manual);
  assert.equal(manual.boughtPutStrike, 140);
  const display = collapseLegsForDisplay(manual.legs);
  assert.equal(display.length, 3);
  const put115 = display.find((l) => l.position.option.strike === 115);
  const put140 = display.find((l) => l.position.option.strike === 140 && l.position.option.right === 'put');
  const call140 = display.find((l) => l.position.option.strike === 140 && l.position.option.right === 'call');
  assert.equal(put115?.qty, 2);
  assert.equal(put140?.qty, 1);
  assert.equal(call140?.qty, 1);
});

test('manual group resolves legs by fingerprint when broker ids change after refresh', () => {
  const holdings = [
    leg('p115_new_a', 'PLTR', 'option', -1, { strike: 115, expiry: '2029-01-19', right: 'put' }),
    leg('p115_new_b', 'PLTR', 'option', -1, { strike: 115, expiry: '2029-01-19', right: 'put' }),
    leg('p140_new', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
    leg('c140_new', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
  ];
  const fp115 = legFingerprint(holdings[0]);
  const fp140p = legFingerprint(holdings[2]);
  const fp140c = legFingerprint(holdings[3]);
  const merged = applyHoldingGroupOverrides(holdings, {
    manualGroups: [{
      id: 'mg-stale',
      strategy: 'MSL',
      symbol: 'PLTR',
      accountId: 'a1',
      legs: [
        { id: 'stale_p115a', units: -2, fingerprint: fp115 },
        { id: 'stale_p140', units: 1, fingerprint: fp140p },
        { id: 'stale_c140', units: 1, fingerprint: fp140c },
      ],
    }],
  });
  assert.equal(assertLegConservation(holdings, merged).ok, true);
  const manual = merged.groups.find((g) => g.id === 'mg-stale');
  assert.ok(manual);
  assert.equal(manual.boughtPutStrike, 140);
  const display = collapseLegsForDisplay(manual.legs);
  assert.equal(display.length, 3);
  assert.ok(!merged.ungrouped.some((u) => u.option?.strike === 140 && u.option?.right === 'put'));
});