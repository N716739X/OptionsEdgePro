import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  CLOUDFLARE_SUBREQUEST_LIMIT,
  partitionScoresRequest,
  SCORES_MAX_TICKERS_PER_REQUEST,
} from '../scores-invocation-budget.mjs';
import { scoreTicker, scoreWatchlistTickersForApi } from '../worker.js';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

function ymd(daysOut) {
  const d = new Date(Date.now() + daysOut * 86400000);
  return d.toISOString().slice(0, 10);
}

function createScoreDb() {
  let d1Ops = 0;
  return {
    get d1Ops() { return d1Ops; },
    prepare(sql) {
      return {
        bind() {
          return {
            async run() { d1Ops += 1; return {}; },
            async first() { d1Ops += 1; return null; },
            async all() { d1Ops += 1; return { results: [] }; },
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

test('partitionScoresRequest caps tickers and marks overflow retry', () => {
  const parts = partitionScoresRequest(['MU', 'TSLA', 'NVDA', 'ALAB'], 3);
  assert.deepEqual(parts.toScore, ['MU', 'TSLA', 'NVDA']);
  assert.equal(parts.retry.length, 1);
  assert.equal(parts.retry[0].ticker, 'ALAB');
  assert.equal(parts.retry[0].retry, true);
});

test('refreshDashboard batches scores client-side (2 tickers, concurrency 3)', () => {
  assert.match(dev, /var SCORES_CLIENT_BATCH_SIZE = 2/);
  assert.match(dev, /var SCORES_CLIENT_BATCH_CONCURRENCY = 3/);
  const refresh = dev.slice(dev.indexOf('function refreshDashboard'), dev.indexOf('// Initial load'));
  assert.match(refresh, /chunkTickerList\(tickers, SCORES_CLIENT_BATCH_SIZE\)/);
  assert.match(refresh, /fetchScoresBatch/);
});

test('two-ticker scoreWatchlistTickersForApi stays under Cloudflare subrequest cap', async () => {
  const near = ymd(38);
  const leapSynth = ymd(400);
  const leapMsl1 = ymd(800);
  const leapMsl2 = ymd(750);
  const price = 742;
  const strikes = [680, 700, 720, 740, 760, 780];
  let fetchCalls = 0;
  const db = createScoreDb();
  const restore = installFetch(async (url) => {
    const u = String(url);
    if (u.includes('api.marketdata.app') || u.includes('twelvedata.com')) fetchCalls += 1;
    if (u.includes('/options/chain/')) return Response.json(chainJson(strikes, price));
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
  try {
    const { results, budget } = await scoreWatchlistTickersForApi(
      { DB: db, TD_KEY: 'td', MD_TOKEN: 'md' },
      ['MU', 'ALAB'],
      { MU: { value: 0.5, source: 'manual', updatedAt: Date.now() }, ALAB: { value: -1.2, source: 'webhook', updatedAt: Date.now() } },
      { openMrDisplayOn: false },
    );
    assert.equal(results.length, 2);
    const total = (budget && budget.used) || (fetchCalls + db.d1Ops);
    assert.ok(total < CLOUDFLARE_SUBREQUEST_LIMIT, 'subrequests used=' + total + ' fetch=' + fetchCalls + ' d1=' + db.d1Ops);
    assert.ok(budget.used < CLOUDFLARE_SUBREQUEST_LIMIT);
  } finally {
    restore();
  }
});

test('subrequest limit error on expirations triggers cache fallback when cache exists', async () => {
  const ticker = 'ALAB';
  const payload = {
    snapshot: { ticker, price: 88, change: 1, changePct: 1.2, week52H: 120, week52L: 40, expirations: [ymd(400)] },
    msl: { pills: 'og', chainScored: true, score: 4, total: 5, grade: 'B', c1: true, c2: true, c3: true, c8: true },
    mslValid: true,
    mslExpiry: ymd(400),
    chainScored: true,
  };
  const db = {
    prepare(sql) {
      return {
        bind() {
          return {
            async run() { return {}; },
            async first() {
              if (String(sql).includes('FROM score_cache')) {
                return { payload: JSON.stringify(payload), updated_at: Date.now() };
              }
              return null;
            },
            async all() { return { results: [] }; },
          };
        },
      };
    },
  };
  const restore = installFetch(async (url) => {
    const u = String(url);
    if (u.includes('/options/expirations/')) {
      throw new Error('Too many subrequests by single Worker invocation');
    }
    if (u.includes('/stocks/quotes/')) {
      return Response.json({ s: 'ok', last: [88], change: [1], changepct: [0.01], '52weekHigh': [120], '52weekLow': [40] });
    }
    return Response.json({});
  });
  try {
    const out = await scoreTicker(ticker, { DB: db, MD_TOKEN: 'md', SCORES_INVOCATION_BUDGET: { max: 48, used: 40, fetch: 35, d1: 5 } }, {
      value: -2, source: 'webhook', updatedAt: Date.now(),
    });
    assert.ok(out.mslLeapsUnavailable == null || out.staleFromCache || out.mslFromCache || out.msl?.chainScored,
      'should not leave misleading leaps-unavailable when cache can serve');
  } finally {
    restore();
  }
});