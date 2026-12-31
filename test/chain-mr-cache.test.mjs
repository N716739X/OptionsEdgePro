import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  backfillFromScoreCache,
  incomeDtePass,
  liveMrScore,
  recoverScoreFromCache,
  resolveChainFetch,
  scoreTicker,
} from '../worker.js';

function chainGet(script) {
  const calls = [];
  return {
    calls,
    async get(url) {
      calls.push(String(url));
      const step = script[calls.length - 1] || script[script.length - 1];
      return { status: step.status, text: step.text == null ? '' : step.text };
    },
  };
}

test('resolveChainFetch adds strikeLimit only on the live fallback after 204, 402, or 403', async () => {
  const sided = 'https://api.marketdata.app/v1/options/chain/NVDA/?expiration=2027-01-15&side=put&token=SECRET';
  const open = 'https://api.marketdata.app/v1/options/chain/NVDA/?expiration=2027-01-15&token=SECRET';

  const hit = chainGet([{ status: 200, text: '{"s":"ok","strike":[100]}' }]);
  const cached = await resolveChainFetch(sided, hit.get);
  assert.equal(cached.chainMode, 'cached');
  assert.equal(hit.calls.length, 1);
  assert.equal(new URL(hit.calls[0]).searchParams.get('mode'), 'cached');
  assert.equal(new URL(hit.calls[0]).searchParams.has('strikeLimit'), false);

  for (const status of [204, 402, 403]) {
    const miss = chainGet([
      { status, text: '' },
      { status: 200, text: '{"s":"ok"}' },
    ]);
    const live = await resolveChainFetch(sided, miss.get);
    assert.equal(live.chainMode, 'live', 'status ' + status);
    assert.equal(miss.calls.length, 2, 'status ' + status);
    assert.equal(new URL(miss.calls[0]).searchParams.has('strikeLimit'), false, 'status ' + status);
    const retry = new URL(miss.calls[1]);
    assert.equal(retry.searchParams.has('mode'), false, 'status ' + status);
    assert.equal(retry.searchParams.get('strikeLimit'), '40', 'status ' + status);
    assert.equal(retry.searchParams.get('side'), 'put');
  }

  const both = chainGet([
    { status: 204, text: '' },
    { status: 200, text: '{"s":"ok"}' },
  ]);
  await resolveChainFetch(open, both.get);
  assert.equal(new URL(both.calls[1]).searchParams.has('side'), false);
  assert.equal(new URL(both.calls[1]).searchParams.get('strikeLimit'), '30');

  const preset = chainGet([
    { status: 204, text: '' },
    { status: 200, text: '{"s":"ok"}' },
  ]);
  const withLimit = sided + '&strikeLimit=12';
  await resolveChainFetch(withLimit, preset.get);
  assert.equal(new URL(preset.calls[1]).searchParams.get('strikeLimit'), '12');
});

test('income DTE is strict 30–45 for monthlies and weeklies', () => {
  assert.equal(incomeDtePass(29, '2027-01-15'), false);
  assert.equal(incomeDtePass(27, '2027-01-15'), false);
  assert.equal(incomeDtePass(50, '2027-01-15'), false);
  assert.equal(incomeDtePass(30, '2027-01-15'), true);
  assert.equal(incomeDtePass(45, '2027-01-15'), true);
  assert.equal(incomeDtePass(29, '2027-01-08'), false);
  assert.equal(incomeDtePass(30, '2027-01-08'), true);
  assert.equal(incomeDtePass(45, '2027-01-08'), true);
  assert.equal(incomeDtePass(46, '2027-01-08'), false);
  assert.equal(incomeDtePass(null, '2027-01-15'), null);
});

test('live MR is scored into ENTRY READY, WAIT FOR MR, or structure-only CONFIRM MR', () => {
  const ready = liveMrScore({ structureScore: 5, structureTotal: 5, mr: -2.15, direction: 'bull' });
  assert.equal(ready.hasMr, true);
  assert.equal(ready.mrPass, true);
  assert.equal(ready.score, 7);
  assert.equal(ready.total, 7);
  assert.equal(ready.grade, 'A');
  assert.equal(ready.action, 'ENTRY READY');

  const waiting = liveMrScore({ structureScore: 5, structureTotal: 5, mr: 0.78, direction: 'bull' });
  assert.equal(waiting.mrPass, false);
  assert.equal(waiting.score, 5);
  assert.equal(waiting.total, 7);
  assert.equal(waiting.grade, 'B');
  assert.equal(waiting.action, 'WAIT FOR MR');

  const callReady = liveMrScore({ structureScore: 5, structureTotal: 5, mr: 2, direction: 'call' });
  assert.equal(callReady.action, 'ENTRY READY');
  assert.equal(callReady.score, 7);
  const callWait = liveMrScore({ structureScore: 5, structureTotal: 5, mr: 1.99, direction: 'call' });
  assert.equal(callWait.action, 'WAIT FOR MR');
  assert.equal(callWait.mrPass, false);
  assert.equal(callWait.grade, 'B');

  const synth = liveMrScore({ structureScore: 3, structureTotal: 3, mr: -2, direction: 'bull' });
  assert.equal(synth.score, 5);
  assert.equal(synth.total, 5);
  assert.equal(synth.action, 'ENTRY READY');

  const unset = liveMrScore({ structureScore: 5, structureTotal: 5, mr: null, direction: 'bull' });
  assert.equal(unset.hasMr, false);
  assert.equal(unset.score, 5);
  assert.equal(unset.total, 5);
  assert.equal(unset.grade, 'B');
  assert.equal(unset.action, 'CONFIRM MR');
  assert.equal(liveMrScore({ structureScore: 4, structureTotal: 5, mr: '', direction: 'bull' }).action, 'CONFIRM MR');

  const weak = liveMrScore({ structureScore: 2, structureTotal: 5, mr: -3, direction: 'bull' });
  assert.equal(weak.structureStrong, false);
  assert.equal(weak.action, null);
  assert.equal(weak.score, 4);
  assert.equal(weak.total, 7);
});

test('score_cache backfill restores CC, Synth, and MSL and refreshes MR', () => {
  const live = {
    ccChainOk: false,
    ccStrike: null,
    ccPremium: null,
    cc: { c2: null, c3: null, c4: null, c5: null, c6: null, c7: null, score: 0, total: 4 },
    synth: { chainScored: false, c1: null, c3: null, c4: null, c7: null, score: 0, total: 3 },
    msl: { chainScored: false, c1: null, c2: null, score: 0, total: 5 },
    chainScored: false,
    ivRank: null,
    mslExpiry: null,
  };
  const cached = {
    ccValid: true,
    ccExpiry: '2027-01-15',
    ccDte: 29,
    ccStrike: 110,
    ccPremium: 2.5,
    ccPremPct: 2.5,
    leapsExpiry: '2028-06-16',
    ivRank: 41,
    cc: { pills: 'og', c2: true, resist: true, c3: true, c4: true, c5: true, c7: true },
    synth: { pills: 'og', chainScored: true, c1: false, leaps: true, sameStrike: true, liq: true, c3: true, c4: true },
    msl: { pills: 'og', chainScored: true, c1: false, c2: true, c3: true, c8: true, threeXPass: true, threeXFail: false },
  };
  const filled = backfillFromScoreCache(live, cached, { value: -2.4 });
  assert.equal(filled.staleChains, true);
  assert.equal(filled.ccFromCache, true);
  assert.equal(filled.synthFromCache, true);
  assert.equal(filled.mslFromCache, true);
  assert.equal(filled.ccStrike, 110);
  assert.equal(filled.cc.c5, true);
  assert.equal(filled.cc.c2, false);
  assert.equal(filled.cc.action, 'WAIT FOR MR');
  assert.equal(filled.synth.chainScored, true);
  assert.equal(filled.synth.c4, true);
  assert.equal(filled.synth.c1, true);
  assert.equal(filled.synth.action, 'ENTRY READY');
  assert.equal(filled.synth.score, 8);
  assert.equal(filled.synth.total, 8);
  assert.equal(filled.synth.grade, 'A');
  assert.equal(filled.msl.chainScored, true);
  assert.equal(filled.msl.c2, true);
  assert.equal(filled.msl.c1, true);
  assert.equal(filled.chainScored, true);
  assert.equal(filled.ivRank, 41);
  assert.equal(filled.mslExpiry, '2028-06-16');
  assert.equal(filled.synthExpiry, '2028-06-16');
  assert.notEqual(filled.cc.c5, null);
  assert.notEqual(filled.synth.c4, null);
  assert.notEqual(filled.msl.c2, null);
});

function ymd(daysAhead) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + daysAhead);
  return d.toISOString().slice(0, 10);
}
function normalizeExpiry(dateStr) {
  const d = new Date(dateStr + 'T12:00:00Z');
  if (d.getUTCDay() === 4) {
    d.setUTCDate(d.getUTCDate() + 1);
    return d.toISOString().slice(0, 10);
  }
  return dateStr;
}

function createScoreDb(seed) {
  const rows = new Map();
  const sqlLog = [];
  if (seed) {
    for (const [ticker, payload] of Object.entries(seed)) {
      rows.set(ticker, { payload: JSON.stringify(payload), updated_at: 1 });
    }
  }
  return {
    sqlLog,
    rows,
    prepare(sql) {
      sqlLog.push(sql);
      const api = {
        args: [],
        bind(...a) { this.args = a; return this; },
        async run() {
          if (sql.includes('INTO score_cache')) {
            rows.set(this.args[0], { payload: this.args[1], updated_at: this.args[2] });
          }
          return { success: true };
        },
        async first() {
          if (sql.includes('FROM score_cache')) {
            const row = rows.get(this.args[0]);
            return row ? { payload: row.payload } : null;
          }
          return null;
        },
        async all() { return { results: [] }; },
      };
      return api;
    },
  };
}

function installFetch(handler) {
  const original = globalThis.fetch;
  globalThis.fetch = handler;
  return () => { globalThis.fetch = original; };
}

test('D1 score_cache backfill keeps CC, Synth, and MSL when upstream chains fail', async () => {
  const near = ymd(35);
  const leaps = ymd(600);
  const cached = {
    ccValid: true,
    ccExpiry: near,
    ccDte: 35,
    ccStrike: 110,
    ccPremium: 3,
    ccPremPct: 3,
    leapsExpiry: leaps,
    ivRank: 33,
    cc: { pills: 'og', c2: true, resist: true, c3: true, c4: true, c5: true, c7: true },
    synth: { pills: 'og', chainScored: true, c1: false, leaps: true, sameStrike: true, liq: true, c3: true, c4: true },
    msl: { pills: 'og', chainScored: true, c1: false, c2: true, c3: true, c8: true, threeXPass: true, threeXFail: false },
  };
  const db = createScoreDb({ ZCACHE: cached });
  const calls = [];
  const restore = installFetch(async (url) => {
    const u = String(url);
    calls.push(u);
    if (u.includes('/options/chain/')) return new Response(null, { status: 204 });
    if (u.includes('/stocks/quotes/')) {
      return Response.json({ s: 'ok', last: [100], change: [1], changepct: [0.01], '52weekHigh': [150], '52weekLow': [50] });
    }
    if (u.includes('/stocks/candles/')) return new Response('no', { status: 500 });
    if (u.includes('/sma')) return Response.json({ values: [{ sma: '90' }] });
    if (u.includes('/atr')) return Response.json({ values: [] });
    if (u.includes('/options/expirations/')) return Response.json({ expirations: [near, leaps] });
    if (u.includes('earnings')) return Response.json({ s: 'ok', reportDate: [], earnings: [] });
    return Response.json({});
  });
  try {
    const out = await scoreTicker('ZCACHE', { DB: db, TD_KEY: 'td', MD_TOKEN: 'md' }, {
      value: -2.5, signal: 'buy', source: 'manual', updatedAt: 1,
    });
    assert.equal(out.staleChains, true);
    assert.equal(out.chainScored, true);
    assert.equal(out.ccFromCache, true);
    assert.equal(out.ccStrike, 110);
    assert.equal(out.cc.c5, true);
    assert.equal(out.cc.c2, false);
    assert.equal(out.synthFromCache, true);
    assert.equal(out.synth.chainScored, true);
    assert.equal(out.synth.c1, true);
    assert.equal(out.synth.c4, true);
    assert.notEqual(out.synth.score, null);
    assert.equal(out.mslFromCache, true);
    assert.equal(out.msl.chainScored, true);
    assert.equal(out.msl.c1, true);
    assert.equal(out.msl.c2, true);
    assert.ok(db.sqlLog.some(sql => sql.includes('CREATE TABLE IF NOT EXISTS score_cache')));
    assert.equal(out.cc.c5 == null && out.synth.c4 == null && out.msl.c2 == null, false);
  } finally {
    restore();
  }
});

test('recoverScoreFromCache serves last snapshot with stale flags when live scoring fails', async () => {
  const snapshot = {
    ticker: 'MU',
    price: 87.5,
    change: -1.2,
    changePct: -1.35,
    sma200: 92,
    support: 85,
    expirations: ['2026-01-16', '2027-06-18'],
    ivRank: 42,
    dte: 28,
    expiry: '2026-01-16',
    bestStrike: 82,
    bestPremium: 1.85,
    put: {
      pills: 'og', score: 5, total: 7, grade: 'B', action: 'WAIT FOR MR',
      c1: null, c2: true, c3: null, c4: true, c5: true, c6: true, c7: true, c8: true,
    },
    cc: {
      pills: 'og', score: 4, total: 6, grade: 'C', action: 'WAIT FOR MR', resist: true,
      c1: null, c2: false, c3: true, c4: true, c5: true, c6: true, c7: true,
    },
    synth: {
      pills: 'og', chainScored: true, score: 7, total: 8, grade: 'B', action: 'WAIT FOR MR',
      leaps: true, sameStrike: true, liq: true, c1: false, c2: true, c3: true,
    },
    msl: {
      pills: 'og', chainScored: true, score: 6, total: 8, grade: 'B', action: 'WAIT FOR MR',
      c1: false, c2: true, c3: true, c8: true, threeXPass: true, threeXFail: false,
    },
    ccStrike: 95,
    ccExpiry: '2026-01-16',
    mslExpiry: '2027-06-18',
    synthExpiry: '2027-06-18',
  };
  const db = createScoreDb({ MU: { snapshot } });
  const out = await recoverScoreFromCache('MU', { DB: db }, { value: -2.1, updatedAt: Date.now() }, 'Scoring timed out for MU');
  assert.ok(out);
  assert.equal(out.price, 87.5);
  assert.equal(out.staleFromCache, true);
  assert.equal(out.staleChains, true);
  assert.match(out.scoreWarning, /timed out/i);
  assert.equal(out.put.pills, 'og');
  assert.equal(out.ccFromCache, true);
  assert.equal(out.synth.chainScored, true);
  assert.equal(out.msl.chainScored, true);
  assert.equal(out.put.c2, true);
});

test('same near-term expiry fetches one combined chain and does not add strikeLimit on a cached hit', async () => {
  const near = ymd(35);
  const leaps = ymd(620);
  const chain = {
    s: 'ok',
    side: ['put', 'call'],
    strike: [100, 109],
    delta: [-0.2, 0.3],
    mid: [3, 2.5],
    iv: [0.35, 0.35],
    openInterest: [400, 400],
    bid: [2.9, 2.4],
    ask: [3.1, 2.6],
  };
  const calls = [];
  const restore = installFetch(async (url) => {
    const u = String(url);
    calls.push(u);
    if (u.includes('/options/chain/')) return Response.json(chain);
    if (u.includes('/stocks/quotes/')) {
      return Response.json({ s: 'ok', last: [100], change: [1], changepct: [0.01], '52weekHigh': [180], '52weekLow': [40] });
    }
    if (u.includes('/stocks/candles/')) return new Response('no', { status: 500 });
    if (u.includes('/sma')) return Response.json({ values: [{ sma: '80' }] });
    if (u.includes('/atr')) return Response.json({ values: [] });
    if (u.includes('/options/expirations/')) return Response.json({ expirations: [near, leaps] });
    if (u.includes('earnings')) return Response.json({ s: 'ok', reportDate: [], earnings: [] });
    return Response.json({});
  });
  try {
    const out = await scoreTicker('ZCOMBO', { DB: createScoreDb(), TD_KEY: 'td', MD_TOKEN: 'md' }, null);
    // Chain URLs use raw API Thursday dates — not Friday display normalization.
    const nearCalls = calls.filter((u) => u.includes('/options/chain/') && u.includes('expiration=' + near));
    assert.equal(nearCalls.length, 1);
    const fetched = new URL(nearCalls[0]);
    assert.equal(fetched.searchParams.has('side'), false);
    assert.equal(fetched.searchParams.get('mode'), 'cached');
    assert.equal(fetched.searchParams.has('strikeLimit'), false);
    assert.equal(out.put.c2, null);
    assert.equal(out.put.action, 'CONFIRM MR');
    assert.ok(out.ccStrike != null || out.cc.c5 != null || out.cc.c6 != null);
  } finally {
    restore();
  }
});
