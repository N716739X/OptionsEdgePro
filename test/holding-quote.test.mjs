import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatHealthPrice, resolveUnderlyingQuote } from '../holding-quote.mjs';

test('formatHealthPrice', () => {
  assert.equal(formatHealthPrice(148.2), '$148.20');
  assert.equal(formatHealthPrice(null), null);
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

test('resolveUnderlyingQuote falls back to broker stock', () => {
  const q = resolveUnderlyingQuote('msft', {
    holdings: [{ type: 'stock', symbol: 'MSFT', price: 410 }],
    holdingsRefreshedAt: 3000,
  });
  assert.equal(q.price, 410);
  assert.equal(q.asOfMs, 3000);
  assert.equal(q.source, 'broker');
});