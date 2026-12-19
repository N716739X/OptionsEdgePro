import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  positionMarketValue,
  positionOpenPnl,
  summarizeGroupPnl,
  cushionAboveStrike,
  actionSignalForGroup,
  rollTimingNote,
  lauraHoldingAlertPresets,
  holdingAlertFingerprint,
  planLauraHoldingAlerts,
  computeHoldingManageSnapshot,
  whatToDoNowForGroup,
  mslRollWindowOpen,
} from '../holding-manage.mjs';
import { normalizeSnapTradePosition } from '../snaptrade-holdings.mjs';

const TSLA_MSL = {
  strategy: 'MSL',
  symbol: 'TSLA',
  expiry: '2028-12-15',
  callStrike: 240,
  soldPutStrike: 300,
  boughtPutStrike: 240,
  legs: [
    { id: 'c1', units: 3, position: { id: 'c1', type: 'option', units: 3, option: { right: 'call', strike: 240 } } },
    { id: 'sp1', units: -3, position: { id: 'sp1', type: 'option', units: -3, option: { right: 'put', strike: 300 } } },
    { id: 'bp1', units: 3, position: { id: 'bp1', type: 'option', units: 3, option: { right: 'put', strike: 240 } } },
  ],
};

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

test('LEAPS roll note labels app safety not Laura', () => {
  assert.match(rollTimingNote('MSL', 85), /safety guideline/);
  assert.doesNotMatch(rollTimingNote('MSL', 85), /Laura's typical 90/);
});

test('MSL hold guidance when MR above -2', () => {
  const w = whatToDoNowForGroup(TSLA_MSL, { mr: 0.45, underlyingPrice: 320, dte: 700 });
  assert.match(w.headline, /Hold/);
  assert.match(w.headline, /MR −2/);
  assert.equal(w.mslAdjustReady, false);
  assert.equal(mslRollWindowOpen({ mr: 0.45 }), false);
});

test('MSL roll window guidance at MR -2.1', () => {
  const w = whatToDoNowForGroup(TSLA_MSL, { mr: -2.1, underlyingPrice: 320, dte: 700 });
  assert.match(w.headline, /Roll window is open/);
  assert.match(w.headline, /\$240/);
  assert.match(w.headline, /\$300/);
  assert.equal(w.mslAdjustReady, true);
});

test('MSL roll window opens on buy divergence without MR', () => {
  assert.equal(mslRollWindowOpen({ mr: 0, buyDivConfirmed: true }), true);
});

test('Laura alert presets for each strategy', () => {
  const msl = lauraHoldingAlertPresets(TSLA_MSL);
  assert.ok(msl.some((p) => p.kind === 'laura' && p.body.type === 'mr_minus_2'));
  assert.ok(!msl.some((p) => p.body.type === 'option_near_strike_pct' && p.body.params?.pct === 10));
  assert.ok(!msl.some((p) => p.body.type === 'option_dte' && p.body.params?.days === 90));

  const csp = lauraHoldingAlertPresets({ strategy: 'CSP', symbol: 'AAPL', legs: TSLA_MSL.legs.slice(1, 2) });
  assert.ok(csp.some((p) => p.body.type === 'mr_minus_2'));
  assert.ok(!csp.some((p) => p.body.type === 'option_dte' && p.body.params?.days === 21));

  const cc = lauraHoldingAlertPresets({
    strategy: 'CC',
    symbol: 'AAPL',
    legs: [{ id: 'sc', units: -1, position: { id: 'sc', type: 'option', units: -1, option: { right: 'call' } } }],
  });
  assert.ok(cc.some((p) => p.body.type === 'mr_plus_2'));
  assert.ok(!cc.some((p) => p.body.type === 'option_dte' && p.body.params?.days === 21));

  const sl = lauraHoldingAlertPresets({ strategy: 'SL', symbol: 'NVDA', legs: TSLA_MSL.legs.slice(0, 1) });
  assert.ok(sl.some((p) => p.kind === 'laura' && p.body.type === 'mr_minus_2'));
  assert.ok(!sl.some((p) => p.body.type === 'option_dte' && p.body.params?.days === 90));

  const collar = lauraHoldingAlertPresets({
    strategy: 'Collar',
    symbol: 'AAPL',
    callStrike: 200,
    putStrike: 150,
    legs: [{ id: 'sc', units: -1, position: { id: 'sc', type: 'option', units: -1, option: { right: 'call' } } }],
  });
  assert.ok(collar.some((p) => p.kind === 'laura' && p.body.type === 'price_above'));
});

test('planLauraHoldingAlerts skips duplicates', () => {
  const presets = lauraHoldingAlertPresets(TSLA_MSL);
  const existing = [{ type: 'mr_minus_2', symbol: 'TSLA', positionId: null, params: {} }];
  const plan = planLauraHoldingAlerts(presets, existing);
  assert.equal(plan.skipped.length, 1);
  assert.equal(plan.toCreate.length, 0);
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
  assert.ok(snap.whatToDo.headline);
  assert.ok(snap.lauraAlertPresets.length);
  assert.ok(snap.mslRiskZone);
  assert.ok(snap.cushions.some((c) => c.kind === 'short_put'));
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