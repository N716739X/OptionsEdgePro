import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  positionMarketValue,
  positionOpenPnl,
  summarizeGroupPnl,
  cushionAboveStrike,
  actionSignalForGroup,
  rollTimingNote,
  holdingManageAlertPresets,
  computeHoldingManageSnapshot,
} from '../holding-manage.mjs';
import { normalizeSnapTradePosition } from '../snaptrade-holdings.mjs';

test('normalizeSnapTradePosition passes price and marketValue', () => {
  const row = normalizeSnapTradePosition({
    units: '2',
    price: '150.25',
    cost_basis: '140',
    open_pnl: '2050',
    instrument: {
      kind: 'stock',
      id: 's1',
      symbol: 'AAPL',
      raw_symbol: 'AAPL',
    },
  }, { id: 'acct' });
  assert.equal(row.price, 150.25);
  assert.equal(row.openPnl, 2050);
  assert.equal(row.marketValue, 300.5);
});

test('option market value uses 100× multiplier', () => {
  const row = normalizeSnapTradePosition({
    units: '-1',
    price: '2.5',
    cost_basis: '3',
    instrument: {
      kind: 'option',
      id: 'o1',
      symbol: 'AAPL 261218P00200000',
      option_type: 'PUT',
      strike_price: '200',
      expiration_date: '2026-12-18',
      underlying: { kind: 'stock', symbol: 'AAPL', raw_symbol: 'AAPL' },
    },
  }, { id: 'acct' });
  assert.equal(positionMarketValue(row), -250);
});

test('cushionAboveStrike', () => {
  const c = cushionAboveStrike(110, 100);
  assert.equal(c.dollars, 10);
  assert.equal(c.pct, 10);
});

test('CSP Roll/Close when spot below short put', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 170, expiry: '2026-04-18', legs: [] };
  const act = actionSignalForGroup(g, { underlyingPrice: 168, mr: 0, dte: 30 });
  assert.equal(act.signal, 'Roll / Close');
});

test('CSP Hold with wide cushion and long DTE', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 170, expiry: '2026-08-18', legs: [] };
  const act = actionSignalForGroup(g, { underlyingPrice: 190, mr: 0, dte: 120 });
  assert.equal(act.signal, 'Hold');
});

test('income roll note inside window', () => {
  assert.match(rollTimingNote('CSP', 12), /14–21 DTE/);
});

test('LEAPS roll note plenty of time', () => {
  assert.match(rollTimingNote('MSL', 400), /plenty of time/);
});

test('alert presets include short put and MR', () => {
  const g = {
    strategy: 'CSP',
    symbol: 'AAPL',
    legs: [{
      id: 'p1',
      units: -1,
      position: {
        id: 'p1',
        type: 'option',
        units: -1,
        option: { right: 'put' },
      },
    }],
  };
  const presets = holdingManageAlertPresets(g);
  assert.ok(presets.some((p) => p.label.includes('10%')));
  assert.ok(presets.some((p) => p.body.type === 'mr_minus_2'));
});

test('computeHoldingManageSnapshot builds cushions for MSL', () => {
  const g = {
    strategy: 'MSL',
    symbol: 'NVDA',
    expiry: '2028-06-16',
    soldPutStrike: 180,
    boughtPutStrike: 150,
    legs: [],
  };
  const snap = computeHoldingManageSnapshot(g, {
    underlyingPrice: 200,
    underlyingPriceLabel: 'Live',
    mr: -1.2,
    now: new Date('2026-01-15T12:00:00Z'),
  });
  assert.equal(snap.mslAdjustLink, true);
  assert.ok(snap.mslRiskZone);
  assert.ok(snap.cushions.some((c) => c.kind === 'short_put'));
  assert.equal(snap.action.signal, 'Hold');
});

test('group PnL sums leg openPnl from broker', () => {
  const g = {
    legs: [
      {
        units: 1,
        position: { type: 'option', units: 1, openPnl: 100, avgCost: 5, price: 6 },
      },
      {
        units: -1,
        position: { type: 'option', units: -1, openPnl: -40, avgCost: 2, price: 1.5 },
      },
    ],
  };
  const sum = summarizeGroupPnl(g);
  assert.equal(sum.openPnl, 60);
});