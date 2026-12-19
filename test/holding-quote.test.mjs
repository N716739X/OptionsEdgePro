import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  formatHealthPrice,
  holdingsGroupUnderlyingSymbol,
  isValidUnderlyingPrice,
  resolveUnderlyingQuote,
} from '../holding-quote.mjs';

test('formatHealthPrice', () => {
  assert.equal(formatHealthPrice(148.2), '$148.20');
  assert.equal(formatHealthPrice(null), null);
});

test('isValidUnderlyingPrice rejects zero and negative', () => {
  assert.equal(isValidUnderlyingPrice(0), false);
  assert.equal(isValidUnderlyingPrice(-1), false);
  assert.equal(isValidUnderlyingPrice(10.5), true);
});

test('resolveUnderlyingQuote prefers dashboard card', () => {
  const q = resolveUnderlyingQuote('aapl', {
    cardRow: { price: 190.5, changePct: 1.2, priceAsOf: 1000 },
    holdings: [{ type: 'stock', symbol: 'AAPL', price: 180 }],
    holdingsRefreshedAt: 2000,
  });
  assert.equal(q.price, 190.5);
  assert.equal(q.changePct, 1.2);
  assert.equal(q.asOfMs, 1000);
  assert.equal(q.source, 'dashboard');
});

test('resolveUnderlyingQuote ignores zero dashboard price', () => {
  const q = resolveUnderlyingQuote('pltr', {
    cardRow: { price: 0, loading: false },
    underlyingBySymbol: { PLTR: 204.26 },
  });
  assert.equal(q.price, 204.26);
  assert.equal(q.source, 'holdings-cache');
});

test('resolveUnderlyingQuote falls back to broker stock', () => {
  const q = resolveUnderlyingQuote('msft', {
    holdings: [{ type: 'stock', symbol: 'MSFT', price: 410 }],
    holdingsRefreshedAt: 3000,
  });
  assert.equal(q.price, 410);
  assert.equal(q.asOfMs, 3000);
  assert.equal(q.source, 'broker');
});

test('holdingsGroupUnderlyingSymbol uses leg symbol when group.symbol missing', () => {
  const sym = holdingsGroupUnderlyingSymbol({
    legs: [{ position: { symbol: 'PLTR', type: 'option' } }],
  }, null);
  assert.equal(sym, 'PLTR');
});