import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  autoGroupKey,
  applyHoldingGroupOverrides,
  assertLegConservation,
  collapseLegsForDisplay,
  legFingerprint,
  normalizeOverridesPayload,
  repairManualGroupOverrides,
} from '../holding-groups.mjs';
import { groupHoldingsByStrategy } from '../holding-strategies.mjs';

function countShortPut115OutsideManual(merged) {
  let n = 0;
  for (const u of merged.ungrouped || []) {
    if (u.option?.strike === 115 && u.units < 0) n += Math.abs(u.units);
  }
  for (const g of merged.groups || []) {
    if (g.manual) continue;
    for (const l of g.legs || []) {
      const pos = l.position || l;
      if (pos.option?.strike === 115 && l.units < 0) n += Math.abs(l.units);
    }
  }
  return n;
}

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

test('manual MSL uses matched qty one per leg; excess short put ungrouped', () => {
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
  const manuals = merged.groups.filter((g) => g.manual);
  assert.equal(manuals.length, 1);
  const manual = manuals[0];
  assert.equal(manual.strategy, 'MSL');
  assert.equal(manual.boughtPutStrike, 140);
  const display = collapseLegsForDisplay(manual.legs);
  assert.equal(display.length, 3);
  const put115 = display.find((l) => l.position.option.strike === 115);
  assert.equal(put115?.qty, 1);
  const extra115Qty = countShortPut115OutsideManual(merged);
  assert.equal(extra115Qty, 1);
});

test('repair merges invalid dual manual MSL cards into one spread plus excess', () => {
  const holdings = [
    leg('p115a', 'PLTR', 'option', -1, { strike: 115, expiry: '2029-01-19', right: 'put' }),
    leg('p115b', 'PLTR', 'option', -1, { strike: 115, expiry: '2029-01-19', right: 'put' }),
    leg('p140', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
    leg('c140', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
  ];
  const bad = {
    manualGroups: [
      {
        id: 'mg-a',
        strategy: 'MSL',
        symbol: 'PLTR',
        accountId: 'a1',
        legs: [
          { id: 'p115a', units: -1 },
          { id: 'p115b', units: -1 },
          { id: 'c140', units: 1 },
        ],
      },
      {
        id: 'mg-b',
        strategy: 'MSL',
        symbol: 'PLTR',
        accountId: 'a1',
        legs: [{ id: 'p140', units: 1 }],
      },
    ],
    dissolvedAutoKeys: [],
  };
  const repaired = repairManualGroupOverrides(bad, holdings);
  assert.equal(repaired.manualGroups.length, 1);
  assert.equal(repaired.manualGroups[0].strategy, 'MSL');
  assert.equal(repaired.manualGroups[0].legs.length, 3);
  const merged = applyHoldingGroupOverrides(holdings, repaired);
  assert.equal(assertLegConservation(holdings, merged).ok, true);
  assert.equal(merged.groups.filter((g) => g.manual).length, 1);
  const display = collapseLegsForDisplay(merged.groups.find((g) => g.manual).legs);
  assert.equal(display.length, 3);
  assert.equal(countShortPut115OutsideManual(merged), 1);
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
  assert.equal(countShortPut115OutsideManual(merged), 1);
});