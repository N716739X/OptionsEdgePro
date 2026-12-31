import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import worker, { handleSignup } from '../worker.js';

const WEBHOOK = 'https://marketwatchpro.mattdavis-7f2.workers.dev/api/mr';

function createMrDb() {
  const users = [];
  const userSignals = [];
  const globalSignals = [];
  function upsert(list, keyFn, row) {
    const i = list.findIndex(r => keyFn(r));
    if (i >= 0) list[i] = row;
    else list.push(row);
  }
  return {
    users,
    userSignals,
    globalSignals,
    prepare(sql) {
      const api = {
        args: [],
        bind(...a) { this.args = a; return this; },
        async run() {
          if (sql.startsWith('CREATE') || sql.startsWith('ALTER')) return { success: true };
          if (sql.startsWith('INSERT INTO users')) {
            const [id, email, password_hash, salt, created_at, subscription_status, trial_end, session_id, tier] = this.args;
            users.push({
              id, email, password_hash, salt, created_at, subscription_status, trial_end, session_id, tier,
              stripe_customer_id: null, stripe_subscription_id: null, plan: null, mr_token: null,
            });
            return { success: true };
          }
          if (sql.startsWith('UPDATE users SET session_id')) {
            const u = users.find(u => u.id === this.args[1]);
            if (u) u.session_id = this.args[0];
            return { success: true };
          }
          if (sql.startsWith('UPDATE users SET subscription_status = ? WHERE id')) {
            const u = users.find(u => u.id === this.args[1]);
            if (u) u.subscription_status = this.args[0];
            return { success: true };
          }
          if (sql.startsWith('UPDATE users SET mr_token')) {
            const u = users.find(u => u.id === this.args[1]);
            if (u) u.mr_token = this.args[0];
            return { success: true };
          }
          if (sql.includes('INTO user_mr_signals')) {
            const [user_id, ticker, signal, mr_value, interval, source, updated_at, bar_key] = this.args;
            upsert(userSignals, r => r.user_id === user_id && r.ticker === ticker, {
              user_id, ticker, signal, mr_value, interval, source, updated_at, bar_key: bar_key == null ? null : bar_key,
            });
            return { success: true };
          }
          if (sql.startsWith('DELETE FROM user_mr_signals')) {
            const [user_id, ticker] = this.args;
            for (let i = userSignals.length - 1; i >= 0; i--) {
              if (userSignals[i].user_id === user_id && userSignals[i].ticker === ticker) userSignals.splice(i, 1);
            }
            return { success: true };
          }
          if (sql.includes('INTO mr_signals')) {
            const [ticker, signal, mr_value, interval, updated_at, bar_key] = this.args;
            upsert(globalSignals, r => r.ticker === ticker, {
              ticker, signal, mr_value, interval, updated_at, bar_key: bar_key == null ? null : bar_key,
            });
            return { success: true };
          }
          if (sql.startsWith('DELETE FROM mr_signals')) {
            const ticker = this.args[0];
            for (let i = globalSignals.length - 1; i >= 0; i--) {
              if (globalSignals[i].ticker === ticker) globalSignals.splice(i, 1);
            }
            return { success: true };
          }
          if (sql.includes('chain_cache') || sql.includes('iv_history')) return { success: true };
          throw new Error('Unhandled SQL run: ' + sql);
        },
        async first() {
          if (sql.includes('mr_token = ?')) {
            const u = users.find(u => u.mr_token === this.args[0]);
            return u ? { id: u.id } : null;
          }
          if (sql.startsWith('SELECT id FROM users WHERE email')) {
            const u = users.find(u => u.email === this.args[0]);
            return u ? { id: u.id } : null;
          }
          if (sql.startsWith('SELECT tier, email')) {
            const u = users.find(u => u.id === this.args[0]);
            return u ? { tier: u.tier, email: u.email } : null;
          }
          if (sql.startsWith('SELECT * FROM users')) {
            if (sql.includes('WHERE email')) return users.find(u => u.email === this.args[0]) || null;
            if (sql.includes('WHERE id')) return users.find(u => u.id === this.args[0]) || null;
          }
          if (sql.includes('FROM user_mr_signals')) {
            const [user_id, ticker] = this.args;
            return userSignals.find(s => s.user_id === user_id && s.ticker === ticker) || null;
          }
          if (sql.includes('FROM mr_signals')) {
            return globalSignals.find(s => s.ticker === this.args[0]) || null;
          }
          if (sql.startsWith('CREATE') || sql.startsWith('ALTER')) return null;
          if (sql.includes('chain_cache') || sql.includes('iv_history')) return null;
          throw new Error('Unhandled SQL first: ' + sql);
        },
        async all() {
          if (sql.includes('FROM user_mr_signals')) {
            const uid = this.args[0];
            return { results: userSignals.filter(s => s.user_id === uid) };
          }
          if (sql.includes('FROM mr_signals')) return { results: globalSignals.slice() };
          if (sql.includes('chain_cache') || sql.includes('iv_history')) return { results: [] };
          return { results: [] };
        },
      };
      return api;
    },
  };
}

function envWith(db, extra = {}) {
  return {
    DB: db,
    JWT_SECRET: 'test-jwt-secret',
    TD_KEY: 'TD_SUPER_SECRET',
    MD_TOKEN: 'MD_SUPER_SECRET',
    ...extra,
  };
}

function post(url, body, token) {
  const headers = { 'Content-Type': 'application/json', Origin: 'https://n716739x.github.io' };
  if (token) headers.Authorization = 'Bearer ' + token;
  return new Request(url, { method: 'POST', headers, body: JSON.stringify(body) });
}

async function signupActive(db, email) {
  const res = await handleSignup(post('https://worker.test/auth/signup', { email, password: 'password1' }), envWith(db));
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  const user = db.users.find(u => u.email === email);
  user.subscription_status = 'active';
  user.tier = 'trader';
  return body.token;
}

function quoteBody() {
  return {
    close: '100', price: '100', change: '1', percent_change: '1',
    fifty_two_week: { high: '150', low: '50' }, high: '150', low: '50',
  };
}

test('per-user MR tokens, webhook values, manual override, and isolation', async () => {
  const db = createMrDb();
  const tokenA = await signupActive(db, 'a@example.com');
  const tokenB = await signupActive(db, 'b@example.com');
  const env = envWith(db, { MR_TOKEN: 'global-secret' });

  const first = await worker.fetch(new Request('https://worker.test/api/mr/token', {
    headers: { Authorization: 'Bearer ' + tokenA, Origin: 'https://n716739x.github.io' },
  }), env);
  const setupA = await first.json();
  assert.equal(first.status, 200);
  assert.match(setupA.token, /^[0-9a-f]{64}$/);
  assert.equal(setupA.webhookUrl, WEBHOOK);
  assert.deepEqual(setupA.samplePayload, {
    token: setupA.token,
    ticker: '{{ticker}}',
    interval: '{{interval}}',
    mr: '{{plot_0}}',
  });

  const again = await worker.fetch(new Request('https://worker.test/api/mr/token', {
    headers: { Authorization: 'Bearer ' + tokenA },
  }), env);
  const setupA2 = await again.json();
  assert.equal(setupA2.token, setupA.token);

  const regen = await worker.fetch(post('https://worker.test/api/mr/token/regenerate', {}, tokenA), env);
  const setupA3 = await regen.json();
  assert.equal(regen.status, 200);
  assert.match(setupA3.token, /^[0-9a-f]{64}$/);
  assert.notEqual(setupA3.token, setupA.token);
  assert.equal(setupA3.samplePayload.token, setupA3.token);

  const tokenBsetup = await (await worker.fetch(new Request('https://worker.test/api/mr/token', {
    headers: { Authorization: 'Bearer ' + tokenB },
  }), env)).json();
  assert.notEqual(tokenBsetup.token, setupA3.token);

  const old = await worker.fetch(post('https://worker.test/api/mr', {
    token: setupA.token, ticker: 'AAPL', mr: 1.49, interval: '4h',
  }), env);
  assert.equal(old.status, 403);
  assert.deepEqual(await old.json(), { error: 'bad token' });

  async function push(token, body) {
    const res = await worker.fetch(post('https://worker.test/api/mr', { token, ...body }), env);
    const json = await res.json();
    assert.equal(res.status, 200, JSON.stringify(json));
    return json;
  }

  const neutral = await push(setupA3.token, { ticker: 'NASDAQ:AAPL', mr: 1.49, interval: '240' });
  assert.equal(neutral.signal, 'neutral');
  assert.equal(neutral.mr, 1.49);
  const neg = await push(setupA3.token, { ticker: 'MSFT', mr: '-0.30', interval: '4h' });
  assert.equal(neg.signal, 'neutral');
  assert.equal(neg.mr, -0.3);
  const buy = await push(setupA3.token, { ticker: 'NVDA', mr: -2 });
  assert.equal(buy.signal, 'buy');
  const sell = await push(setupA3.token, { ticker: 'AMD', mr: 2.1 });
  assert.equal(sell.signal, 'sell');
  const alertBuy = await push(setupA3.token, { ticker: 'PLTR', alert: 'Deeply Oversold long' });
  assert.equal(alertBuy.signal, 'buy');
  assert.equal(alertBuy.mr, null);
  const alertSell = await push(setupA3.token, { ticker: 'AVGO', signal: 'overbought spike' });
  assert.equal(alertSell.signal, 'sell');

  const bWrite = await push(tokenBsetup.token, { ticker: 'AAPL', mr: -3.25, interval: '4h' });
  assert.equal(bWrite.signal, 'buy');

  const listA = await (await worker.fetch(new Request('https://worker.test/api/mr?token=' + setupA3.token), env)).json();
  const aaplA = listA.signals.find(s => s.ticker === 'AAPL');
  assert.equal(aaplA.mr_value, 1.49);
  assert.equal(aaplA.signal, 'neutral');
  assert.equal(aaplA.source, 'webhook');
  assert.equal(listA.signals.some(s => s.mr_value === -3.25), false);

  const listB = await (await worker.fetch(new Request('https://worker.test/api/mr?token=' + tokenBsetup.token), env)).json();
  assert.equal(listB.signals.length, 1);
  assert.equal(listB.signals[0].ticker, 'AAPL');
  assert.equal(listB.signals[0].mr_value, -3.25);

  const placeholder = await worker.fetch(post('https://worker.test/api/mr', {
    token: setupA3.token, ticker: 'MU', mr: '{{plot_0}}', interval: '{{interval}}',
  }), env);
  assert.equal(placeholder.status, 400);
  assert.deepEqual(await placeholder.json(), { error: 'Invalid mr value (unexpanded placeholder)' });

  const cleared = await push(setupA3.token, { ticker: 'MSFT', clear: true });
  assert.deepEqual(cleared, { ok: true, ticker: 'MSFT', cleared: true });
  const reset = await push(setupA3.token, { ticker: 'AMD', signal: 'reset' });
  assert.equal(reset.cleared, true);
  const after = await (await worker.fetch(new Request('https://worker.test/api/mr?token=' + setupA3.token + '&ticker=MSFT'), env)).json();
  assert.equal(after.signal, null);

  const bad = await worker.fetch(post('https://worker.test/api/mr', { token: 'nope', ticker: 'AAPL', mr: 1 }), env);
  assert.equal(bad.status, 403);

  const globalRes = await worker.fetch(post('https://worker.test/api/mr', {
    token: 'global-secret', ticker: 'TSLA', mr: -3, interval: '4h',
  }), env);
  const globalBody = await globalRes.json();
  assert.equal(globalRes.status, 200, JSON.stringify(globalBody));
  assert.equal(globalBody.signal, 'buy');
  assert.equal(db.globalSignals.some(s => s.ticker === 'TSLA' && s.mr_value === -3), true);
  assert.equal(db.userSignals.some(s => s.ticker === 'TSLA'), false);

  const manual = await worker.fetch(post('https://worker.test/api/mr/manual', {
    ticker: 'googl', mr: 1.49, interval: '4h',
  }, tokenA), env);
  const manualBody = await manual.json();
  assert.equal(manual.status, 200, JSON.stringify(manualBody));
  assert.equal(manualBody.signal, 'neutral');
  assert.equal(manualBody.source, 'manual');
  assert.equal(manualBody.mr, 1.49);
  const manualSell = await worker.fetch(post('https://worker.test/api/mr/manual', { ticker: 'META', mr: 4 }, tokenA), env);
  assert.equal((await manualSell.json()).signal, 'sell');
  const manualBuy = await worker.fetch(post('https://worker.test/api/mr/manual', { ticker: 'NFLX', mr: -2.5 }, tokenA), env);
  assert.equal((await manualBuy.json()).signal, 'buy');
  const tooBig = await worker.fetch(post('https://worker.test/api/mr/manual', { ticker: 'META', mr: 21 }, tokenA), env);
  assert.equal(tooBig.status, 400);
  const userList = await (await worker.fetch(new Request('https://worker.test/api/mr/user', {
    headers: { Authorization: 'Bearer ' + tokenA },
  }), env)).json();
  assert.equal(userList.signals.find(s => s.ticker === 'GOOGL').source, 'manual');
  const clearedManual = await worker.fetch(post('https://worker.test/api/mr/manual', { ticker: 'META', clear: true }, tokenA), env);
  assert.deepEqual(await clearedManual.json(), { ok: true, ticker: 'META', cleared: true });
  const userList2 = await (await worker.fetch(new Request('https://worker.test/api/mr/user', {
    headers: { Authorization: 'Bearer ' + tokenA },
  }), env)).json();
  assert.equal(userList2.signals.some(s => s.ticker === 'META'), false);

  const unconfigured = await worker.fetch(post('https://worker.test/api/mr', {}), {});
  assert.equal(unconfigured.status, 503);
});

test('scoring uses the real user MR and leaves it unset when absent', async () => {
  const db = createMrDb();
  const token = await signupActive(db, 'scorer@example.com');
  const env = envWith(db, { MR_TOKEN: 'global-secret' });
  const setup = await (await worker.fetch(new Request('https://worker.test/api/mr/token', {
    headers: { Authorization: 'Bearer ' + token },
  }), env)).json();

  await worker.fetch(post('https://worker.test/api/mr', {
    token: setup.token, ticker: 'NVDA', mr: 1.49, interval: '4h',
  }), env);
  await worker.fetch(post('https://worker.test/api/mr', {
    token: setup.token, ticker: 'AMD', mr: -2.1, interval: '4h',
  }), env);
  await worker.fetch(post('https://worker.test/api/mr/manual', {
    ticker: 'MU', mr: 3.5, interval: '4h',
  }, token), env);
  await worker.fetch(post('https://worker.test/api/mr', {
    token: 'global-secret', ticker: 'TSLA', mr: -3, interval: '4h',
  }), env);
  await worker.fetch(post('https://worker.test/api/mr', {
    token: 'global-secret', ticker: 'NVDA', mr: -9, interval: '4h',
  }), env);

  const seen = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    seen.push(u);
    if (u.includes('time_series')) throw new Error('time_series should not be fetched for MR');
    if (u.includes('/quote')) return new Response(JSON.stringify(quoteBody()), { status: 200 });
    if (u.includes('/sma')) return new Response(JSON.stringify({ values: [{ sma: '90' }] }), { status: 200 });
    if (u.includes('expirations')) return new Response(JSON.stringify({ expirations: [] }), { status: 200 });
    if (u.includes('/atr')) return new Response(JSON.stringify({ values: [] }), { status: 200 });
    if (u.includes('earnings')) return new Response(JSON.stringify({ earnings: [] }), { status: 200 });
    return new Response('{}', { status: 200 });
  };
  try {
    const scoreTickerList = ['NVDA', 'AMD', 'MU', 'TSLA', 'GOOG'];
    const mergedScores = [];
  for (let i = 0; i < scoreTickerList.length; ) {
      const chunk = scoreTickerList.slice(i, i + 3);
      i += chunk.length;
      const res = await worker.fetch(post('https://worker.test/api/scores', { tickers: chunk }, token), env);
      const body = await res.json();
      assert.equal(res.status, 200, JSON.stringify(body));
      const retry = (body.scores || []).filter((s) => s.retry);
      const scored = (body.scores || []).filter((s) => !s.retry);
      mergedScores.push(...scored);
      for (const r of retry) {
        const res2 = await worker.fetch(post('https://worker.test/api/scores', { tickers: [r.ticker] }, token), env);
        const body2 = await res2.json();
        assert.equal(res2.status, 200, JSON.stringify(body2));
        mergedScores.push(...(body2.scores || []).filter((s) => !s.retry));
      }
    }
    const by = Object.fromEntries(mergedScores.map((s) => [s.ticker, s]));
    for (const t of ['NVDA', 'AMD', 'MU', 'TSLA', 'GOOG']) {
      assert.equal(by[t].error, undefined, t + ' ' + JSON.stringify(by[t]));
    }

    assert.equal(by.NVDA.meanRev, 1.49);
    assert.equal(by.NVDA.weeklyMeanRev, 1.49);
    assert.equal(by.NVDA.ethMr.value, 1.49);
    assert.equal(by.NVDA.ethMr.signal, 'neutral');
    assert.equal(by.NVDA.ethMr.source, 'webhook');
    assert.equal(by.NVDA.put.c2, false);
    assert.equal(by.NVDA.cc.c2, false);
    assert.equal(by.NVDA.synth.c1, false);
    assert.equal(by.NVDA.msl.c1, false);

    assert.equal(by.AMD.meanRev, -2.1);
    assert.equal(by.AMD.ethMr.signal, 'buy');
    assert.equal(by.AMD.put.c2, true);
    assert.equal(by.AMD.cc.c2, false);
    assert.equal(by.AMD.msl.c1, true);

    assert.equal(by.MU.meanRev, 3.5);
    assert.equal(by.MU.ethMr.source, 'manual');
    assert.equal(by.MU.ethMr.signal, 'sell');
    assert.equal(by.MU.cc.c2, true);
    assert.equal(by.MU.put.c2, false);

    assert.equal(by.TSLA.meanRev, -3);
    assert.equal(by.TSLA.ethMr.source, 'webhook');
    assert.equal(by.TSLA.put.c2, true);

    assert.equal(by.GOOG.meanRev, null);
    assert.equal(by.GOOG.weeklyMeanRev, null);
    assert.equal(by.GOOG.ethMr, null);
    assert.equal(by.GOOG.put.c2, null);
    assert.equal(by.GOOG.cc.c2, null);
    assert.equal(by.GOOG.synth.c1, null);
    assert.equal(by.GOOG.msl.c1, null);

    assert.equal(seen.some(u => u.includes('time_series')), false);
  } finally {
    globalThis.fetch = original;
  }

  const src = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
  const scoreFn = src.slice(src.indexOf('async function scoreTicker'), src.indexOf('const IV_SEED_VER'));
  assert.equal(scoreFn.includes('api.twelvedata.com/time_series'), false);
  assert.equal(scoreFn.includes('interval=30min'), false);
  assert.equal(scoreFn.includes('calcMeanRev'), false);
  assert.equal(src.includes('function calcMeanRev'), false);
});

test('POST /api/mr returns before the storage write resolves', async () => {
  const db = createMrDb();
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const orig = db.prepare.bind(db);
  db.prepare = function(sql) {
    const api = orig(sql);
    const run = api.run.bind(api);
    api.run = async function() {
      if (sql.includes('INTO user_mr_signals')) await gate;
      return run();
    };
    return api;
  };
  const token = await signupActive(db, 'fast@example.com');
  const env = envWith(db);
  const setup = await (await worker.fetch(new Request('https://worker.test/api/mr/token', {
    headers: { Authorization: 'Bearer ' + token },
  }), env)).json();
  const jobs = [];
  const ctx = { waitUntil(p) { jobs.push(p); } };
  const res = await worker.fetch(post('https://worker.test/api/mr', {
    token: setup.token, ticker: 'AVGO', mr: -0.27, interval: '4h',
  }), env, ctx);
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  assert.equal(body.ticker, 'AVGO');
  assert.equal(body.mr, -0.27);
  assert.equal(body.signal, 'neutral');
  assert.equal(jobs.length, 1);
  assert.equal(db.userSignals.length, 0);
  release();
  await jobs[0];
  assert.equal(db.userSignals.length, 1);
  assert.equal(db.userSignals[0].ticker, 'AVGO');
  assert.equal(db.userSignals[0].mr_value, -0.27);
  assert.equal(db.userSignals[0].source, 'webhook');
});

test('MR webhook retries of the same bar do not duplicate, and an older bar does not clobber a newer one', async () => {
  const db = createMrDb();
  const token = await signupActive(db, 'idem@example.com');
  const env = envWith(db);
  const setup = await (await worker.fetch(new Request('https://worker.test/api/mr/token', {
    headers: { Authorization: 'Bearer ' + token },
  }), env)).json();
  const bar = 1734476400000;
  async function push(body) {
    const res = await worker.fetch(post('https://worker.test/api/mr', { token: setup.token, ...body }), env);
    assert.equal(res.status, 200);
    return res.json();
  }
  await push({ ticker: 'PLTR', mr: -0.4, interval: '4h', time: bar });
  const first = db.userSignals.find(s => s.ticker === 'PLTR');
  assert.equal(first.mr_value, -0.4);
  assert.equal(first.bar_key, bar);
  const stamp = first.updated_at;
  await push({ ticker: 'PLTR', mr: -0.4, interval: '4h', time: bar });
  assert.equal(db.userSignals.filter(s => s.ticker === 'PLTR').length, 1);
  assert.equal(db.userSignals.find(s => s.ticker === 'PLTR').updated_at, stamp);
  await push({ ticker: 'PLTR', mr: -9, interval: '4h', time: bar - 4 * 3600000 });
  assert.equal(db.userSignals.find(s => s.ticker === 'PLTR').mr_value, -0.4);
  await push({ ticker: 'PLTR', mr: -2.5, interval: '4h', time: bar + 4 * 3600000 });
  assert.equal(db.userSignals.find(s => s.ticker === 'PLTR').mr_value, -2.5);
  assert.equal(db.userSignals.filter(s => s.ticker === 'PLTR').length, 1);
});

test('index.html is byte-identical to marketwatch-dev.html and the MR setup UI is present', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  const live = readFileSync(new URL('../index.html', import.meta.url));
  assert.equal(Buffer.compare(dev, live), 0);
  const html = dev.toString('utf8');
  assert.match(html, /id="mr-setup-btn"/);
  assert.match(html, />TV MR Setup</);
  assert.match(html, /MR Unset/);
  assert.match(html, /api\/mr\/manual/);
  assert.match(html, /\{\{plot_0\}\}/);
  assert.match(html, /IA-Mean-Reversion \[3\.6\]/);
  assert.match(html, /Once Per Bar Close/);
  assert.match(html, /Greater Than/);
  assert.equal(html.includes('function calcMeanRev'), false);
  assert.equal(html.includes('function fetchMeanRev'), false);
});
