import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { groupHoldingsByStrategy, positionSide } from '../holding-strategies.mjs';

test('positionSide from units sign', () => {
  assert.equal(positionSide(2), 'long');
  assert.equal(positionSide(-1), 'short');
  assert.equal(positionSide(0), null);
});

function leg(id, symbol, type, units, opt) {
  return {
    id,
    accountId: 'a1',
    accountName: 'Test',
    symbol,
    qty: Math.abs(units),
    units,
    side: units > 0 ? 'long' : 'short',
    avgCost: 100,
    type,
    option: opt || null,
  };
}

// Precedence: same-strike SL is matched before MSL even when a put spread exists (Laura rolls the sold put in place).
test('PLTR: SL at 140 + ungrouped long put x2 at 115', () => {
  const holdings = [
    leg('c1', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
    leg('p1', 'PLTR', 'option', -1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
    leg('p2', 'PLTR', 'option', 2, { strike: 115, expiry: '2029-01-19', right: 'put' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'SL');
  assert.equal(groups[0].putStrike, 140);
  assert.equal(groups[0].sameStrike, true);
  assert.equal(ungrouped.length, 1);
  assert.equal(ungrouped[0].units, 2);
  assert.equal(ungrouped[0].option.strike, 115);
});

test('rolled PLTR: MSL (115 call / 140 short put / 115 long put) + extra long put', () => {
  const holdings = [
    leg('c1', 'PLTR', 'option', 1, { strike: 115, expiry: '2029-01-19', right: 'call' }),
    leg('p1', 'PLTR', 'option', -1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
    leg('p2', 'PLTR', 'option', 2, { strike: 115, expiry: '2029-01-19', right: 'put' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'MSL');
  assert.equal(groups[0].callStrike, 115);
  assert.equal(groups[0].soldPutStrike, 140);
  assert.equal(groups[0].boughtPutStrike, 115);
  assert.equal(ungrouped.length, 1);
  assert.equal(ungrouped[0].units, 1);
  assert.equal(ungrouped[0].option.strike, 115);
});

test('140C + 115P x2 short → cross-strike SL x1 + CSP on leftover short put', () => {
  const holdings = [
    leg('c1', 'PLTR', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
    leg('p1', 'PLTR', 'option', -2, { strike: 115, expiry: '2029-01-19', right: 'put' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 2);
  const sl = groups.find((g) => g.strategy === 'SL');
  const csp = groups.find((g) => g.strategy === 'CSP');
  assert.ok(sl);
  assert.ok(csp);
  assert.equal(sl.callStrike, 140);
  assert.equal(sl.putStrike, 115);
  assert.equal(csp.strike, 115);
  assert.equal(ungrouped.length, 0);
});

test('rolled TSLA MSL: 200C / 300 short put / 240 long put x3', () => {
  const holdings = [
    leg('c', 'TSLA', 'option', 3, { strike: 200, expiry: '2028-12-15', right: 'call' }),
    leg('sp', 'TSLA', 'option', -3, { strike: 300, expiry: '2028-12-15', right: 'put' }),
    leg('bp', 'TSLA', 'option', 3, { strike: 240, expiry: '2028-12-15', right: 'put' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'MSL');
  assert.equal(groups[0].callStrike, 200);
  assert.equal(groups[0].soldPutStrike, 300);
  assert.equal(groups[0].boughtPutStrike, 240);
  assert.equal(ungrouped.length, 0);
});

test('does not auto-group SL across different expiries (manual Group only)', () => {
  const holdings = [
    leg('c1', 'PLTR', 'option', 1, { strike: 115, expiry: '2029-01-19', right: 'call' }),
    leg('p1', 'PLTR', 'option', -1, { strike: 140, expiry: '2028-06-16', right: 'put' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'CSP');
  assert.equal(ungrouped.length, 1);
  assert.equal(ungrouped[0].option.right, 'call');
});

test('MSL groups three option legs on same expiry', () => {
  const holdings = [
    leg('c', 'NVDA', 'option', 1, { strike: 200, expiry: '2028-06-16', right: 'call' }),
    leg('sp', 'NVDA', 'option', -1, { strike: 180, expiry: '2028-06-16', right: 'put' }),
    leg('bp', 'NVDA', 'option', 1, { strike: 150, expiry: '2028-06-16', right: 'put' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'MSL');
  assert.equal(groups[0].soldPutStrike, 180);
  assert.equal(groups[0].boughtPutStrike, 150);
  assert.equal(ungrouped.length, 0);
});

test('Collar: stock + long put + short call same expiry', () => {
  const holdings = [
    leg('stk', 'AAPL', 'stock', 200, null),
    leg('lp', 'AAPL', 'option', 2, { strike: 180, expiry: '2026-06-20', right: 'put' }),
    leg('sc', 'AAPL', 'option', -2, { strike: 220, expiry: '2026-06-20', right: 'call' }),
  ];
  const { groups, ungrouped } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'Collar');
  assert.equal(groups[0].putStrike, 180);
  assert.equal(groups[0].callStrike, 220);
  assert.equal(ungrouped.length, 0);
});

test('CSP labels naked short put', () => {
  const holdings = [
    leg('p', 'AAPL', 'option', -2, { strike: 170, expiry: '2026-03-20', right: 'put' }),
  ];
  const { groups } = groupHoldingsByStrategy(holdings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].strategy, 'CSP');
  assert.equal(groups[0].legs[0].qty, 2);
});

test('index.html is byte-identical to marketwatch-dev.html', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.equal(idx, dev);
});