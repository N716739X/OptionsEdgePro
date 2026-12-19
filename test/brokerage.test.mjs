import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from '../worker.js';
import { handleBrokerageStatus } from '../brokerage.mjs';

const PRICES = {
  STRIPE_MONTHLY_PRICE: 'p',
  STRIPE_ANNUAL_PRICE: 'p',
  STRIPE_TRADER_MONTHLY_PRICE: 'p',
  STRIPE_TRADER_ANNUAL_PRICE: 'p',
};

function stubDb() {
  return {
    prepare() {
      return {
        bind() { return this; },
        async run() { return {}; },
        async first() { return null; },
        async all() { return { results: [] }; },
      };
    },
  };
}

test('GET /api/brokerage/status is {enabled:false} without secrets', async () => {
  const res = await worker.fetch(new Request('https://w/api/brokerage/status'), {
    DB: stubDb(),
    JWT_SECRET: 'x',
    ...PRICES,
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.deepEqual(data, { enabled: false });
});

test('GET /api/brokerage/accounts requires auth', async () => {
  const res = await worker.fetch(new Request('https://w/api/brokerage/accounts'), {
    DB: stubDb(),
    JWT_SECRET: 'x',
    SNAPTRADE_CLIENT_ID: 'c',
    SNAPTRADE_CONSUMER_KEY: 'k',
    ...PRICES,
  });
  assert.equal(res.status, 401);
});

test('handleBrokerageStatus enabled with secrets', async () => {
  const res = await handleBrokerageStatus(
    { SNAPTRADE_CLIENT_ID: 'a', SNAPTRADE_CONSUMER_KEY: 'b' },
    { 'Content-Type': 'application/json' },
  );
  const data = await res.json();
  assert.equal(data.enabled, true);
});