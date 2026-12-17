import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import worker, {
  accessDecision,
  allowedOriginList,
  applyBillingEvent,
  buildUpstreamUrl,
  corsHeadersFor,
  handleCheckout,
  handleProxy,
  handleSignup,
  handleWebhook,
  priceIdFor,
  requireAuth,
  resolveBillingAction,
  verifyStripeSignature,
} from '../worker.js';

const require = createRequire(import.meta.url);
const netlifyProxy = require('../functions/proxy.js');

const PRICES = {
  STRIPE_MONTHLY_PRICE: 'price_ia_monthly',
  STRIPE_ANNUAL_PRICE: 'price_ia_annual',
  STRIPE_TRADER_MONTHLY_PRICE: 'price_trader_monthly',
  STRIPE_TRADER_ANNUAL_PRICE: 'price_trader_annual',
};

function createMemoryDb() {
  const users = [];
  function userBy(sql, args) {
    if (sql.includes('WHERE email')) return users.find(u => u.email === args[0]) || null;
    if (sql.includes('stripe_subscription_id')) return users.find(u => u.stripe_subscription_id === args[0]) || null;
    if (sql.includes('stripe_customer_id')) return users.find(u => u.stripe_customer_id === args[0]) || null;
    if (sql.includes('WHERE id')) return users.find(u => u.id === args[0]) || null;
    return null;
  }
  return {
    users,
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
              stripe_customer_id: null, stripe_subscription_id: null, plan: null,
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
          if (sql.startsWith('UPDATE users SET stripe_customer_id')) {
            const [stripe_customer_id, stripe_subscription_id, subscription_status, plan, tier, trial_end, id] = this.args;
            const u = users.find(u => u.id === id);
            if (u) Object.assign(u, { stripe_customer_id, stripe_subscription_id, subscription_status, plan, tier, trial_end });
            return { success: true };
          }
          throw new Error('Unhandled SQL run: ' + sql);
        },
        async first() {
          if (sql.startsWith('SELECT id FROM users WHERE email')) {
            const u = userBy(sql, this.args);
            return u ? { id: u.id } : null;
          }
          if (sql.startsWith('SELECT session_id')) {
            const u = users.find(u => u.id === this.args[0]);
            return u ? { session_id: u.session_id } : null;
          }
          if (sql.startsWith('SELECT tier, email')) {
            const u = users.find(u => u.id === this.args[0]);
            return u ? { tier: u.tier, email: u.email } : null;
          }
          if (sql.startsWith('SELECT * FROM users')) return userBy(sql, this.args);
          if (sql.startsWith('CREATE') || sql.startsWith('ALTER')) return null;
          throw new Error('Unhandled SQL first: ' + sql);
        },
        async all() { return { results: [] }; },
      };
      return api;
    },
  };
}

function envWith(db, extra = {}) {
  return { DB: db, JWT_SECRET: 'test-jwt-secret', STRIPE_WEBHOOK_SECRET: 'whsec_test', STRIPE_SECRET_KEY: 'sk_test_secret', TD_KEY: 'TD_SUPER_SECRET', MD_TOKEN: 'MD_SUPER_SECRET', ...PRICES, ...extra };
}

function post(url, body, token) {
  const headers = { 'Content-Type': 'application/json', Origin: 'https://n716739x.github.io' };
  if (token) headers.Authorization = 'Bearer ' + token;
  return new Request(url, { method: 'POST', headers, body: JSON.stringify(body) });
}

async function signStripe(secret, rawBody, timestamp) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(timestamp + '.' + rawBody));
  const hex = [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `t=${timestamp},v1=${hex}`;
}

async function signup(db, email = 'trader@example.com') {
  const res = await handleSignup(post('https://worker.test/auth/signup', { email, password: 'password1' }), envWith(db));
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  return { token: body.token, user: db.users.find(u => u.email === email), body };
}

test('signup does not start a trial, and the JWT cannot open data routes', async () => {
  const db = createMemoryDb();
  const { token, user, body } = await signup(db);
  assert.equal(body.access, false);
  assert.equal(body.status, 'inactive');
  assert.equal(user.subscription_status, 'inactive');
  assert.equal(user.trial_end, null);
  assert.equal(user.stripe_customer_id, null);

  const gate = await requireAuth(post('https://worker.test/api/scores', { tickers: ['TSLA'] }, token), envWith(db));
  assert.equal(gate.error.status, 402);
  const denied = await gate.error.json();
  assert.equal(denied.stack, undefined);
  assert.match(denied.error, /Subscription required/);
});

test('access follows D1, so a still-valid JWT loses access when billing changes', async () => {
  const db = createMemoryDb();
  const { token, user } = await signup(db);
  const now = Math.floor(Date.now() / 1000);

  user.subscription_status = 'active';
  user.tier = 'trader';
  user.plan = 'annual';
  let gate = await requireAuth(post('https://worker.test/api/scores', {}, token), envWith(db));
  assert.equal(gate.error, undefined);
  assert.equal(gate.decision.ok, true);
  assert.equal(gate.decision.tier, 'trader');

  user.subscription_status = 'past_due';
  gate = await requireAuth(post('https://worker.test/api/scores', {}, token), envWith(db));
  assert.equal(gate.error.status, 402);

  user.subscription_status = 'paused';
  gate = await requireAuth(post('https://worker.test/api/scores', {}, token), envWith(db));
  assert.equal(gate.error.status, 402);

  user.subscription_status = 'trialing';
  user.trial_end = now - 10;
  gate = await requireAuth(post('https://worker.test/api/scores', {}, token), envWith(db));
  assert.equal(gate.error.status, 402);
  assert.equal(user.subscription_status, 'trial_expired');

  user.subscription_status = 'trialing';
  user.trial_end = now + 86400;
  gate = await requireAuth(post('https://worker.test/api/scores', {}, token), envWith(db));
  assert.equal(gate.decision.status, 'trialing');
});

test('accessDecision ignores a would-be JWT status and lets admins through', () => {
  const now = 1_700_000_000;
  assert.equal(accessDecision({ email: 'a@b.co', subscription_status: 'active' }, now).ok, true);
  assert.equal(accessDecision({ email: 'a@b.co', subscription_status: 'inactive' }, now).ok, false);
  assert.equal(accessDecision({ email: 'a@b.co', subscription_status: 'past_due' }, now).ok, false);
  assert.equal(accessDecision({ email: 'a@b.co', subscription_status: 'paused' }, now).ok, false);
  assert.equal(accessDecision({ email: 'a@b.co', subscription_status: 'trialing', trial_end: now + 5 }, now).ok, true);
  assert.equal(accessDecision({ email: 'a@b.co', subscription_status: 'trialing', trial_end: now - 1 }, now).persistStatus, 'trial_expired');
  const admin = accessDecision({ email: 'mattdavis@whiskerseeker.com', subscription_status: 'past_due' }, now);
  assert.equal(admin.ok, true);
  assert.equal(admin.tier, 'trader');
});

test('stripe signatures reject missing, forged, and stale headers', async () => {
  const secret = 'whsec_test';
  const raw = '{"type":"checkout.session.completed"}';
  const ts = 1_700_000_000;
  const good = await signStripe(secret, raw, ts);
  assert.equal(await verifyStripeSignature(raw, good, secret, ts), true);
  assert.equal(await verifyStripeSignature(raw, good, '', ts), false);
  assert.equal(await verifyStripeSignature(raw, '', secret, ts), false);
  assert.equal(await verifyStripeSignature(raw, good, 'whsec_other', ts), false);
  assert.equal(await verifyStripeSignature(raw + ' ', good, secret, ts), false);
  assert.equal(await verifyStripeSignature(raw, good, secret, ts + 301), false);
  assert.equal(await verifyStripeSignature(raw, `t=${ts},v1=deadbeef`, secret, ts), false);
  assert.equal(await verifyStripeSignature(raw, null, secret, ts), false);
});

test('webhook signature gates billing changes, then cancel, failure, and recovery update D1', async () => {
  const db = createMemoryDb();
  const { token, user } = await signup(db);
  const env = envWith(db);
  const ts = 1_700_000_000;
  const completed = {
    type: 'checkout.session.completed',
    data: { object: {
      metadata: { user_id: user.id, tier: 'trader', plan: 'annual' },
      customer: 'cus_1',
      subscription: 'sub_1',
      payment_status: 'no_payment_required',
    } },
  };
  const raw = JSON.stringify(completed);

  const forged = await handleWebhook(new Request('https://worker.test/stripe/webhook', {
    method: 'POST',
    headers: { 'stripe-signature': `t=${ts},v1=deadbeef` },
    body: raw,
  }), env, { nowSec: ts });
  assert.equal(forged.status, 400);
  assert.equal(user.subscription_status, 'inactive');

  const unsigned = await handleWebhook(new Request('https://worker.test/stripe/webhook', {
    method: 'POST',
    body: raw,
  }), { ...env, STRIPE_WEBHOOK_SECRET: '' }, { nowSec: ts });
  assert.equal(unsigned.status, 400);
  assert.equal(user.subscription_status, 'inactive');

  const header = await signStripe(env.STRIPE_WEBHOOK_SECRET, raw, ts);
  const ok = await handleWebhook(new Request('https://worker.test/stripe/webhook', {
    method: 'POST',
    headers: { 'stripe-signature': header },
    body: raw,
  }), env, {
    nowSec: ts,
    fetchSubscription: async () => ({
      id: 'sub_1',
      status: 'trialing',
      trial_end: Math.floor(Date.now() / 1000) + 7 * 86400,
      customer: 'cus_1',
      metadata: { user_id: user.id, tier: 'trader', plan: 'annual' },
      items: { data: [{ id: 'si_1', price: { id: 'price_trader_annual' } }] },
    }),
  });
  assert.equal(ok.status, 200);
  assert.equal(user.subscription_status, 'trialing');
  assert.equal(user.tier, 'trader');
  assert.equal(user.plan, 'annual');
  assert.equal(user.stripe_customer_id, 'cus_1');
  assert.ok(user.trial_end > Math.floor(Date.now() / 1000));
  let gate = await requireAuth(post('https://worker.test/', {}, token), env);
  assert.equal(gate.decision.ok, true);

  await applyBillingEvent(db, {
    type: 'invoice.payment_failed',
    data: { object: { customer: 'cus_1', subscription: 'sub_1', amount_paid: 0 } },
  }, env);
  assert.equal(user.subscription_status, 'past_due');
  gate = await requireAuth(post('https://worker.test/', {}, token), env);
  assert.equal(gate.error.status, 402);

  await applyBillingEvent(db, {
    type: 'invoice.paid',
    data: { object: { customer: 'cus_1', subscription: 'sub_1', amount_paid: 0 } },
  }, env);
  assert.equal(user.subscription_status, 'past_due');

  await applyBillingEvent(db, {
    type: 'invoice.paid',
    data: { object: { customer: 'cus_1', subscription: 'sub_1', amount_paid: 34900 } },
  }, env);
  assert.equal(user.subscription_status, 'active');
  gate = await requireAuth(post('https://worker.test/', {}, token), env);
  assert.equal(gate.decision.ok, true);

  await applyBillingEvent(db, {
    type: 'customer.subscription.deleted',
    data: { object: { id: 'sub_1', customer: 'cus_1', status: 'canceled', metadata: { user_id: user.id } } },
  }, env);
  assert.equal(user.subscription_status, 'inactive');
  assert.equal(user.stripe_subscription_id, null);
  assert.equal(user.stripe_customer_id, 'cus_1');
  gate = await requireAuth(post('https://worker.test/', {}, token), env);
  assert.equal(gate.error.status, 402);
});

test('checkout uses the selected tier and does not grant a second trial to an existing subscriber', async () => {
  const db = createMemoryDb();
  const { token, user } = await signup(db);
  const env = envWith(db);
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    calls.push({ url: String(url), body: opts.body || '', redirect: opts.redirect });
    if (String(url).includes('/subscriptions/')) {
      return new Response(JSON.stringify({
        id: 'sub_1',
        status: 'active',
        items: { data: [{ id: 'si_1', price: { id: 'price_trader_annual' } }] },
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return new Response(JSON.stringify({ url: 'https://billing.stripe.com/session/test' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  try {
    const fresh = resolveBillingAction({ subscription_status: 'inactive' }, 'trader', 'annual', env);
    assert.equal(fresh.kind, 'checkout');
    assert.equal(fresh.priceId, 'price_trader_annual');
    assert.equal(fresh.grantTrial, true);
    assert.equal(priceIdFor(env, 'nope', 'monthly'), null);
    assert.notEqual(priceIdFor(env, 'trader', 'annual'), priceIdFor(env, 'ia', 'monthly'));

    const res = await handleCheckout(post('https://worker.test/stripe/checkout', {
      tier: 'trader',
      plan: 'annual',
      successUrl: 'https://evil.example/phish',
      cancelUrl: 'https://evil.example/cancel',
    }, token), env);
    const body = await res.json();
    assert.equal(res.status, 200, JSON.stringify(body));
    assert.equal(body.via, 'checkout');
    const sent = calls[0].body;
    assert.match(sent, /price_trader_annual/);
    assert.doesNotMatch(sent, /price_ia_monthly/);
    assert.match(sent, /trial_period_days/);
    assert.match(sent, /metadata%5Btier%5D=trader/);
    assert.match(sent, /metadata%5Bplan%5D=annual/);
    assert.doesNotMatch(sent, /evil\.example/);
    assert.match(sent, /n716739x\.github\.io/);

    calls.length = 0;
    user.subscription_status = 'trialing';
    user.stripe_customer_id = 'cus_1';
    user.stripe_subscription_id = 'sub_1';
    user.trial_end = Math.floor(Date.now() / 1000) + 86400;
    const upgrade = resolveBillingAction(user, 'ia', 'monthly', env);
    assert.equal(upgrade.kind, 'portal');
    assert.equal(upgrade.priceId, 'price_ia_monthly');
    assert.equal(upgrade.grantTrial, false);

    const changed = await handleCheckout(post('https://worker.test/stripe/checkout', {
      tier: 'trader',
      plan: 'annual',
      successUrl: 'https://n716739x.github.io/OptionsEdgePro/',
    }, token), env);
    const changedBody = await changed.json();
    assert.equal(changedBody.via, 'portal');
    assert.match(calls.map(c => c.url).join('\n'), /billing_portal\/sessions/);
    const portalBody = calls.find(c => c.url.includes('billing_portal')).body;
    assert.match(portalBody, /price_trader_annual/);
    assert.doesNotMatch(portalBody, /trial_period_days/);
    assert.doesNotMatch(portalBody, /price_ia_monthly/);
  } finally {
    globalThis.fetch = original;
  }
});

test('proxy allowlist refuses SSRF and key-smuggling, and only then attaches the vendor key', async () => {
  const env = { TD_KEY: 'TD_SUPER_SECRET', MD_TOKEN: 'MD_SUPER_SECRET' };
  const rejected = [
    { target: 'https://evil.example/?x=api.twelvedata.com' },
    { target: 'https://api.twelvedata.com.evil.example/quote' },
    { target: 'https://evil.example@api.twelvedata.com/quote' },
    { target: 'http://api.twelvedata.com/quote' },
    { target: 'https://api.twelvedata.com:8443/quote' },
    { target: 'https://api.twelvedata.com/secret-export' },
    { target: 'https://api.twelvedata.com/quote/extra' },
    { mdPath: 'https://evil.example/' },
    { mdPath: 'options/chain/../../../etc' },
    { mdPath: 'stocks/candles/5/AAPL/' },
    { mdPath: 'options/chain/TSLA/?token=nope' },
    { mdPath: '//evil.example/options/chain/TSLA/' },
  ];
  for (const attempt of rejected) {
    const built = buildUpstreamUrl({
      ...attempt,
      env,
      searchParams: new URLSearchParams({ path: attempt.mdPath || '', side: 'put', token: 'client-token' }),
    });
    assert.ok(built.error, JSON.stringify(attempt));
    const flat = JSON.stringify(built);
    assert.equal(flat.includes('TD_SUPER_SECRET'), false, flat);
    assert.equal(flat.includes('MD_SUPER_SECRET'), false, flat);
  }

  const quote = buildUpstreamUrl({
    target: 'https://api.twelvedata.com/quote?symbol=TSLA&apikey=LEAKED&country=United%20States',
    env,
  });
  const quoteUrl = new URL(quote.url);
  assert.equal(quoteUrl.hostname, 'api.twelvedata.com');
  assert.equal(quoteUrl.pathname, '/quote');
  assert.equal(quoteUrl.searchParams.get('apikey'), 'TD_SUPER_SECRET');
  assert.equal(quoteUrl.searchParams.get('symbol'), 'TSLA');
  assert.equal(quoteUrl.username, '');

  const chain = buildUpstreamUrl({
    mdPath: 'options/chain/tsla/',
    searchParams: new URLSearchParams({
      path: 'options/chain/tsla/',
      side: 'put',
      expiration: '2027-01-15',
      token: 'client-token',
      url: 'https://evil.example',
    }),
    env,
  });
  const chainUrl = new URL(chain.url);
  assert.equal(chainUrl.hostname, 'api.marketdata.app');
  assert.equal(chainUrl.pathname, '/v1/options/chain/TSLA/');
  assert.equal(chainUrl.searchParams.get('token'), 'MD_SUPER_SECRET');
  assert.equal(chainUrl.searchParams.get('side'), 'put');
  assert.equal(chainUrl.searchParams.has('url'), false);
  assert.equal(chainUrl.searchParams.get('token') === 'client-token', false);
});

test('authenticated proxy does not fetch a smuggled host and does not follow redirects', async () => {
  const db = createMemoryDb();
  const { token, user } = await signup(db);
  user.subscription_status = 'active';
  const env = envWith(db);
  const seen = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    seen.push({ url: String(url), redirect: opts.redirect });
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try {
    const evil = await handleProxy(new Request(
      'https://worker.test/?url=' + encodeURIComponent('https://evil.example/?x=api.twelvedata.com'),
      { headers: { Authorization: 'Bearer ' + token, Origin: 'https://n716739x.github.io' } }
    ), env);
    assert.equal(evil.status, 400);
    assert.equal(seen.length, 0);
    const evilBody = await evil.text();
    assert.equal(evilBody.includes('TD_SUPER_SECRET'), false);

    const userinfo = await handleProxy(new Request(
      'https://worker.test/?url=' + encodeURIComponent('https://attacker@api.twelvedata.com/quote?symbol=AAPL'),
      { headers: { Authorization: 'Bearer ' + token } }
    ), env);
    assert.equal(userinfo.status, 400);
    assert.equal(seen.length, 0);

    const ok = await handleProxy(new Request(
      'https://worker.test/?url=' + encodeURIComponent('https://api.twelvedata.com/quote?symbol=MSFT&apikey=LEAKED'),
      { headers: { Authorization: 'Bearer ' + token } }
    ), env);
    assert.equal(ok.status, 200);
    assert.equal(seen.length, 1);
    const upstream = new URL(seen[0].url);
    assert.equal(upstream.hostname, 'api.twelvedata.com');
    assert.equal(upstream.searchParams.get('apikey'), 'TD_SUPER_SECRET');
    assert.equal(upstream.searchParams.get('symbol'), 'MSFT');
    assert.equal(seen[0].redirect, 'manual');
  } finally {
    globalThis.fetch = original;
  }
});

test('CORS is an allowlist, errors omit stacks, and MR fails closed without a secret', async () => {
  assert.equal(corsHeadersFor('https://evil.example', {})['Access-Control-Allow-Origin'], undefined);
  assert.equal(corsHeadersFor('https://n716739x.github.io', {})['Access-Control-Allow-Origin'], 'https://n716739x.github.io');
  assert.equal(corsHeadersFor('https://n716739x.github.io', { ALLOWED_ORIGINS: 'https://app.example' })['Access-Control-Allow-Origin'], undefined);
  assert.equal(corsHeadersFor('https://app.example', { ALLOWED_ORIGINS: 'https://app.example, https://n716739x.github.io' })['Access-Control-Allow-Origin'], 'https://app.example');
  assert.ok(allowedOriginList(null).includes('https://n716739x.github.io'));

  const preflight = await worker.fetch(new Request('https://worker.test/auth/login', {
    method: 'OPTIONS',
    headers: { Origin: 'https://evil.example' },
  }), {});
  assert.equal(preflight.status, 403);
  assert.equal(preflight.headers.get('access-control-allow-origin'), null);

  const allowed = await worker.fetch(new Request('https://worker.test/auth/login', {
    method: 'OPTIONS',
    headers: { Origin: 'https://n716739x.github.io' },
  }), {});
  assert.equal(allowed.status, 204);
  assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://n716739x.github.io');

  const boom = await worker.fetch(new Request('https://worker.test/auth/signup', {
    method: 'POST',
    headers: { Origin: 'https://n716739x.github.io', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'a@b.co', password: 'password1' }),
  }), { DB: null, JWT_SECRET: 'x' });
  const boomBody = await boom.json();
  assert.equal(boom.status, 500);
  assert.equal(boomBody.error, 'Internal error');
  assert.equal(boomBody.stack, undefined);
  assert.equal(JSON.stringify(boomBody).includes('at '), false);

  const mr = await worker.fetch(new Request('https://worker.test/api/mr', {
    method: 'POST',
    headers: { Origin: 'https://n716739x.github.io', 'Content-Type': 'application/json' },
    body: '{}',
  }), {});
  assert.equal(mr.status, 503);
  const mrBody = await mr.json();
  assert.match(mrBody.error, /not configured/);

  const src = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
  assert.equal(/MR_TOKEN\s*=\s*['"]/.test(src), false);
  assert.equal(src.includes('err.stack'), false);
  assert.equal(src.includes("'Access-Control-Allow-Origin': '*'"), false);
});

test('upgrade UI reads the selected tier instead of hardcoding IA monthly', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  const live = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(dev, live);
  const fn = dev.slice(dev.indexOf('async function doUpgrade'), dev.indexOf('function showPaywall'));
  assert.match(fn, /readUpgradeSelection\(\)/);
  assert.match(fn, /doCheckout\(\s*_selectedTier\s*,\s*_selectedPlan\s*\)/);
  assert.doesNotMatch(fn, /doCheckout\(\s*'ia'\s*,\s*'monthly'\s*\)/);
  assert.match(dev, /stripe\/portal/);
  assert.match(dev, /doManageBilling/);
});

test('legacy Netlify proxy rejects paths outside the options allowlist', async () => {
  const previous = process.env.MARKETDATA_TOKEN;
  process.env.MARKETDATA_TOKEN = 'md-test-token';
  try {
    const bad = await netlifyProxy.handler({
      httpMethod: 'GET',
      headers: { origin: 'https://evil.example' },
      queryStringParameters: { path: 'https://evil.example/', token: 'client' },
    });
    assert.equal(bad.statusCode, 400);
    assert.equal(bad.body.includes('md-test-token'), false);
    assert.equal(bad.headers['Access-Control-Allow-Origin'], undefined);

    const traversal = await netlifyProxy.handler({
      httpMethod: 'GET',
      queryStringParameters: { path: 'options/chain/../../' },
    });
    assert.equal(traversal.statusCode, 400);
  } finally {
    if (previous == null) delete process.env.MARKETDATA_TOKEN;
    else process.env.MARKETDATA_TOKEN = previous;
  }
});
