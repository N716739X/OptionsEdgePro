import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scoreTicker } from '../worker.js';

function ymd(daysOut) {
  const d = new Date(Date.now() + daysOut * 86400000);
  return d.toISOString().slice(0, 10);
}

function createScoreDb() {
  const sqlLog = [];
  return {
    sqlLog,
    prepare(sql) {
      sqlLog.push(sql);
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

function installFetch(handler) {
  const orig = global.fetch;
  global.fetch = handler;
  return () => { global.fetch = orig; };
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

test('scoreTicker finishes MU-like ticker with parallel LEAPS expiries within timeout budget', async () => {
  const near = ymd(38);
  const leapSynth = ymd(400);
  const leapMsl1 = ymd(800);
  const leapMsl2 = ymd(750);
  const price = 742;
  const strikes = [680, 700, 720, 740, 760, 780];
  let maxConcurrent = 0;
  let inFlight = 0;
  const calls = [];
  const restore = installFetch(async (url) => {
    const u = String(url);
    calls.push(u);
    if (u.includes('/options/chain/')) {
      inFlight += 1;
      maxConcurrent = Math.max(maxConcurrent, inFlight);
      await new Promise((r) => setTimeout(r, 120));
      inFlight -= 1;
      return Response.json(chainJson(strikes, price));
    }
    if (u.includes('/stocks/quotes/')) {
      return Response.json({ s: 'ok', last: [price], change: [2], changepct: [0.003], '52weekHigh': [900], '52weekLow': [400] });
    }
    if (u.includes('/stocks/candles/')) return new Response('no', { status: 500 });
    if (u.includes('/sma')) return Response.json({ values: [{ sma: '600' }] });
    if (u.includes('/atr')) return Response.json({ values: [] });
    if (u.includes('/options/expirations/')) {
      return Response.json({ expirations: [near, leapSynth, leapMsl1, leapMsl2] });
    }
    if (u.includes('earnings')) return Response.json({ s: 'ok', reportDate: [], earnings: [] });
    return Response.json({});
  });
  const t0 = Date.now();
  try {
    const out = await scoreTicker('MU', { DB: createScoreDb(), TD_KEY: 'td', MD_TOKEN: 'md' }, {
      value: 0.5, signal: 'neutral', source: 'manual', updatedAt: Date.now(),
    });
    const elapsed = Date.now() - t0;
    assert.ok(!out.error, 'expected full score object');
    assert.equal(out.ticker, 'MU');
    assert.ok(out.price != null, 'price present');
    assert.ok(out.put != null && out.put.score != null, 'CSP scored');
    assert.ok(out.cc != null, 'CC scored');
    assert.ok(maxConcurrent >= 2, 'LEAPS chain fetches should overlap (maxConcurrent=' + maxConcurrent + ')');
    assert.ok(elapsed < 40000, 'should finish well under 45s ticker cap (elapsed=' + elapsed + 'ms)');
    const chainCalls = calls.filter((u) => u.includes('/options/chain/'));
    assert.ok(chainCalls.length >= 3, 'near-term plus LEAPS chains (got ' + chainCalls.length + ')');
  } finally {
    restore();
  }
});