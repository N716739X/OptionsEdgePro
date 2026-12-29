import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scoreTicker, marketDataResponseCacheable } from '../worker.js';

function createScoreDb() {
  return {
    prepare() {
      return {
        bind() {
          return {
            async run() { return {}; },
            async first() { return null; },
            all: async () => ({ results: [] }),
          };
        },
      };
    },
  };
}

function chainJson(strikes, price) {
  const n = strikes.length;
  return {
    s: 'ok',
    side: Array(n).fill('put').concat(Array(n).fill('call')),
    strike: strikes.concat(strikes),
    mid: strikes.map(() => 5),
    delta: strikes.map((s) => (s < price ? -0.25 : 0.35)),
    iv: Array(n * 2).fill(0.4),
    openInterest: Array(n * 2).fill(500),
    bid: Array(n * 2).fill(4.5),
    ask: Array(n * 2).fill(5.5),
  };
}

test('marketDataResponseCacheable rejects empty option chains', () => {
  const url = 'https://api.marketdata.app/v1/options/chain/MU/?expiration=2029-01-19';
  assert.equal(marketDataResponseCacheable(url, 200, '{"s":"no_data","strike":[]}'), false);
  assert.equal(marketDataResponseCacheable(url, 200, '{"s":"ok","strike":[]}'), false);
  assert.equal(marketDataResponseCacheable(url, 200, '{"s":"ok","strike":[100]}'), true);
});

test('scoreTicker requests LEAPS chain with raw Thursday expiration not Friday display', async () => {
  const thursday = '2029-01-18';
  const near = '2026-02-20';
  const price = 120;
  const strikes = [100, 110, 120, 130];
  const chainCalls = [];
  const orig = global.fetch;
  global.fetch = async (url) => {
    const u = String(url);
    if (u.includes('/options/chain/') && u.includes('expiration=')) {
      chainCalls.push(u);
      const badFriday = u.includes('expiration=2029-01-19');
      if (badFriday) {
        return new Response('{"s":"no_data","strike":[]}', { status: 200 });
      }
      return Response.json(chainJson(strikes, price));
    }
    if (u.includes('/stocks/quotes/')) {
      return Response.json({ s: 'ok', last: [price], changepct: [0.01], '52weekHigh': [200], '52weekLow': [50] });
    }
    if (u.includes('/stocks/candles/')) {
      const c = Array(260).fill(price);
      return Response.json({ s: 'ok', c, h: c, l: c, t: c.map((_, i) => i) });
    }
    if (u.includes('/options/expirations/')) {
      return Response.json({ expirations: [near, thursday, '2028-12-21'] });
    }
    if (u.includes('earnings')) return Response.json({ s: 'ok', reportDate: [], earnings: [] });
    return Response.json({});
  };
  try {
    const out = await scoreTicker('MRVL', { DB: createScoreDb(), TD_KEY: 'td', MD_TOKEN: 'md' }, null);
    assert.ok(!out.error, out.error);
    assert.equal(out.synth && out.synth.chainScored, true, 'synth chain should score');
    assert.ok(out.price != null);
    const leaps = chainCalls.filter((u) => u.includes(thursday) || u.includes('2029-01-19'));
    assert.ok(leaps.length > 0, 'expected LEAPS chain fetches');
    assert.ok(
      chainCalls.some((u) => u.includes('expiration=2029-01-18')),
      'must call MarketData with Thursday API expiry, not Friday label',
    );
    assert.ok(
      !chainCalls.some((u) => u.includes('expiration=2029-01-19')),
      'Friday display date must not be used for chain API',
    );
  } finally {
    global.fetch = orig;
  }
});