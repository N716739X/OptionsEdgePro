import assert from 'node:assert/strict';
import { test } from 'node:test';
import { validateHoldingAlertInput, evaluateHoldingAlert } from '../holding-alerts.mjs';
import { normalizeSnapTradePosition } from '../snaptrade-holdings.mjs';

test('validateHoldingAlertInput rejects unknown types', () => {
  const r = validateHoldingAlertInput({ type: 'nope', symbol: 'AAPL' });
  assert.equal(r.ok, false);
});

test('price_above evaluation fires once armed', () => {
  const alert = { type: 'price_above', symbol: 'AAPL', armed: 1, params: { price: 100 } };
  assert.equal(evaluateHoldingAlert(alert, { quotes: { AAPL: 99 } }), null);
  const msg = evaluateHoldingAlert(alert, { quotes: { AAPL: 101 } });
  assert.match(msg, /above \$100/);
});

test('short option near strike pct', () => {
  const pos = normalizeSnapTradePosition({
    units: '-1',
    cost_basis: '2',
    instrument: {
      kind: 'option',
      id: 'opt1',
      symbol: 'AAPL 261218P00200000',
      option_type: 'PUT',
      strike_price: '200',
      expiration_date: '2026-12-18',
      underlying: { kind: 'stock', symbol: 'AAPL', raw_symbol: 'AAPL' },
    },
  }, { id: 'acct' });
  const alert = {
    type: 'option_near_strike_pct',
    symbol: 'AAPL',
    positionId: pos.id,
    armed: 1,
    params: { pct: 5 },
  };
  const ctx = {
    quotes: { AAPL: 198 },
    holdingsByPositionId: { [pos.id]: pos },
  };
  assert.ok(evaluateHoldingAlert(alert, ctx));
});

test('mr_minus_2 uses mr map value field via evaluate wrapper shape', () => {
  const alert = { type: 'mr_minus_2', symbol: 'NVDA', armed: 1, params: {} };
  const ctx = { mrMap: { NVDA: { value: -2.1 } }, quotes: {} };
  assert.match(evaluateHoldingAlert(alert, ctx), /−2/);
});