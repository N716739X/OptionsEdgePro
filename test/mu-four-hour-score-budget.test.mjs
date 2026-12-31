import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scoreTicker } from '../worker.js';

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

function ymd(daysOut) {
  return new Date(Date.now() + daysOut * 86400000).toISOString().slice(0, 10);
}

test('scoreTicker completes when 1H extended fallback is slow (MU-like S/R path)', async () => {
  const near = ymd(38);
  const leaps = ymd(800);
  const price = 87;
  const strikes = [70, 80, 90, 100];
  const restore = (() => {
    const orig = global.fetch;
    global.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/stocks/candles/4H/')) {
        return Response.json({ s: 'no_data' });
      }
      if (u.includes('/stocks/candles/1H/')) {
        await new Promise((r) => setTimeout(r, 20000));
        const c = Array(200).fill(price);
        return Response.json({ s: 'ok', c, h: c, l: c, t: c.map((_, i) => i) });
      }
      if (u.includes('/options/chain/')) {
        const n = strikes.length;
        return Response.json({
          s: 'ok',
          side: Array(n).fill('put').concat(Array(n).fill('call')),
          strike: strikes.concat(strikes),
          mid: Array(n * 2).fill(3),
          delta: strikes.map(() => -0.2).concat(strikes.map(() => 0.3)),
          iv: Array(n * 2).fill(0.4),
          openInterest: Array(n * 2).fill(400),
          bid: Array(n * 2).fill(2.8),
          ask: Array(n * 2).fill(3.2),
        });
      }
      if (u.includes('/stocks/quotes/')) {
        return Response.json({ s: 'ok', last: [price], changepct: [0.01], '52weekHigh': [120], '52weekLow': [50] });
      }
      if (u.includes('/stocks/candles/D/')) return new Response('no', { status: 500 });
      if (u.includes('/sma')) return Response.json({ values: [{ sma: '80' }] });
      if (u.includes('/atr')) return Response.json({ values: [] });
      if (u.includes('/options/expirations/')) {
        return Response.json({ expirations: [near, leaps] });
      }
      if (u.includes('earnings')) return Response.json({ s: 'ok', reportDate: [], earnings: [] });
      return Response.json({});
    };
    return () => { global.fetch = orig; };
  })();
  const t0 = Date.now();
  try {
    const out = await scoreTicker('MU', { DB: createScoreDb(), TD_KEY: 'td', MD_TOKEN: 'md' }, null);
    const elapsed = Date.now() - t0;
    assert.ok(!out.error, out.error);
    assert.equal(out.ticker, 'MU');
    assert.ok(out.price != null);
    assert.ok(elapsed < 40000, 'should not wait on slow 1H (elapsed ' + elapsed + 'ms)');
  } finally {
    restore();
  }
});