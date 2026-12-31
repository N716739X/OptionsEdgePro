// OptionsEdge Pro — Cloudflare Worker (ES Modules format)
// Handles: Auth (signup/login), Stripe checkout, JWT validation, API proxy, scoring engine
//
// Worker secrets / vars (set in Cloudflare, never in this file):
//   JWT_SECRET
//   MD_TOKEN                          MarketData.app
//   TD_KEY                            TwelveData
//   STRIPE_SECRET_KEY
//   STRIPE_WEBHOOK_SECRET             webhook signing secret (whsec_...)
//   STRIPE_MONTHLY_PRICE              IA Edition monthly price id
//   STRIPE_ANNUAL_PRICE               IA Edition annual price id
//   STRIPE_TRADER_MONTHLY_PRICE
//   STRIPE_TRADER_ANNUAL_PRICE
//   MR_TOKEN                          optional shared TradingView webhook (global mr_signals).
//                                     Per-user tokens live on users.mr_token.
//   OPEN_MR_DISPLAY_ENABLED           optional; true/1 to show display-only Open MR (default off).
//   SNAPTRADE_CLIENT_ID               optional; enables brokerage (SnapTrade) when set with:
//   SNAPTRADE_CONSUMER_KEY            SnapTrade Commercial API credentials (server-only).
// Optional:
//   ALLOWED_ORIGINS                   comma-separated origins; replaces the built-in list

// ── Tier & ticker configuration ─────────────────────────────────────────────────
// Admin emails get full Trader-tier access regardless of subscription status
const ADMIN_EMAILS = ['mattdavis@whiskerseeker.com'];
const IA11_TICKERS = ['TSLA','NVDA','AMD','MRVL','PLTR','ALAB','AVGO','MU','GOOG'];
// IA watchlist is 9 names (the old IA11 list minus SATS and NPPTF). Trader adds 14 custom = 23 total.
const TIER_LIMITS = {
  ia:     { tickers: IA11_TICKERS, maxCustom: 0,  maxTotal: IA11_TICKERS.length },
  trader: { tickers: IA11_TICKERS, maxCustom: 14, maxTotal: IA11_TICKERS.length + 14 },
  trial:  { tickers: IA11_TICKERS, maxCustom: 0,  maxTotal: IA11_TICKERS.length },
};
export { TIER_LIMITS, IA11_TICKERS };

// Deployed page is GitHub Pages. Local dev servers are included so a laptop can
// call the Worker. Set ALLOWED_ORIGINS to replace this list (include every origin
// you serve the page from, including a Netlify domain).
const DEFAULT_ORIGINS = [
  'https://n716739x.github.io',
  'http://localhost:3000',
  'http://localhost:5500',
  'http://localhost:8080',
  'http://localhost:8787',
  'http://127.0.0.1:3000',
  'http://127.0.0.1:5500',
  'http://127.0.0.1:8080',
  'http://127.0.0.1:8787',
];

export function allowedOriginList(env) {
  const raw = env && env.ALLOWED_ORIGINS;
  if (raw && String(raw).trim()) {
    return String(raw).split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
  }
  return DEFAULT_ORIGINS.slice();
}

export function corsHeadersFor(origin, env) {
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Vary': 'Origin',
  };
  if (origin && allowedOriginList(env).includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
  }
  return headers;
}

// Filled in per request so existing json() call sites pick up the right origin.
let responseCors = corsHeadersFor(null, null);

function bindCors(request, env) {
  const origin = request && request.headers ? request.headers.get('Origin') : null;
  responseCors = corsHeadersFor(origin, env);
}

// ── JWT helpers (no external libs — pure Web Crypto) ──────────────────────────

async function signJWT(payload, secret) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const enc = (obj) => btoa(JSON.stringify(obj)).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  const data = enc(header) + '.' + enc(payload);
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return data + '.' + sigB64;
}

async function verifyJWT(token, secret) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const data = parts[0] + '.' + parts[1];
    const key = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
    );
    const sig = Uint8Array.from(atob(parts[2].replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const valid = await crypto.subtle.verify('HMAC', key, sig, new TextEncoder().encode(data));
    if (!valid) return null;
    const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
    if (payload.exp && Date.now() / 1000 > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

// ── Password hashing (SHA-256 based) ─────────────────────────────────────────

async function hashPassword(password, salt) {
  const s = salt || crypto.randomUUID();
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password + s));
  const hash = btoa(String.fromCharCode(...new Uint8Array(buf)));
  return { hash, salt: s };
}

// ── DB helpers ────────────────────────────────────────────────────────────────

async function initDB(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at INTEGER NOT NULL, stripe_customer_id TEXT, stripe_subscription_id TEXT, subscription_status TEXT DEFAULT 'inactive', trial_end INTEGER, plan TEXT, session_id TEXT, tier TEXT DEFAULT 'trial')"
  ).run();
  // Add columns if missing (existing tables)
  await db.prepare("ALTER TABLE users ADD COLUMN session_id TEXT").run().catch(() => {});
  await db.prepare("ALTER TABLE users ADD COLUMN tier TEXT DEFAULT 'trial'").run().catch(() => {});
  await db.prepare("ALTER TABLE users ADD COLUMN mr_token TEXT").run().catch(() => {});
  // Cache table for last-known chain data (survives weekends/market closed)
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS chain_cache (ticker TEXT PRIMARY KEY, iv_rank REAL, best_strike REAL, best_premium REAL, best_delta REAL, prem_pct REAL, earnings_risk INTEGER, updated_at INTEGER)"
  ).run();
  // Trailing ~52-week ATM implied-vol samples, for a TRUE IV Rank (implied vol vs its own history).
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS iv_history (ticker TEXT NOT NULL, sample_date TEXT NOT NULL, atm_iv REAL, PRIMARY KEY (ticker, sample_date))"
  ).run();
  // Latest ETH Mean-Reversion (Mean-BT) signal per ticker, pushed in from TradingView alert webhooks.
  // Global table stays for the shared MR_TOKEN (and a future central IA feed).
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS mr_signals (ticker TEXT PRIMARY KEY, signal TEXT, mr_value REAL, interval TEXT, updated_at INTEGER, bar_key INTEGER)"
  ).run();
  await db.prepare("ALTER TABLE mr_signals ADD COLUMN bar_key INTEGER").run().catch(() => {});
  // Per-user readings: each member's TradingView webhook token, or a manual override.
  // bar_key is the bar-open timestamp (ms) so a TradingView retry of the same bar is a no-op.
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS user_mr_signals (user_id TEXT NOT NULL, ticker TEXT NOT NULL, signal TEXT, mr_value REAL, interval TEXT, source TEXT DEFAULT 'webhook', updated_at INTEGER NOT NULL, bar_key INTEGER, PRIMARY KEY (user_id, ticker))"
  ).run();
  await db.prepare("ALTER TABLE user_mr_signals ADD COLUMN bar_key INTEGER").run().catch(() => {});
  // user_mr_open_snap + mr_ia_calibration: created lazily (open MR worker + calibration cron), not on every request.
  // Last good CC / Synth / MSL scores. Created here so a deploy needs no manual migration.
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS score_cache (ticker TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at INTEGER NOT NULL)"
  ).run();
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS user_positions (user_id TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_id, kind))"
  ).run();
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...responseCors, 'Content-Type': 'application/json' },
  });
}

// ── Billing access (database is the source of truth, not the JWT) ─────────────

export function accessDecision(user, nowSec) {
  if (!user) return { ok: false, status: 'inactive', tier: 'trial', message: 'Subscription required' };
  const email = (user.email || '').toLowerCase();
  if (ADMIN_EMAILS.includes(email)) {
    return { ok: true, status: user.subscription_status || 'active', tier: 'trader', admin: true };
  }
  const status = user.subscription_status || 'inactive';
  if (status === 'trialing') {
    const end = Number(user.trial_end || 0);
    if (!end || end < nowSec) {
      return {
        ok: false,
        status: 'trial_expired',
        persistStatus: 'trial_expired',
        tier: user.tier || 'trial',
        message: 'Trial expired — please subscribe to continue',
      };
    }
    return { ok: true, status: 'trialing', tier: user.tier || 'trial' };
  }
  if (status === 'active') return { ok: true, status: 'active', tier: user.tier || 'ia' };
  const messages = {
    past_due: 'Payment failed — update billing to continue',
    paused: 'Subscription is paused',
    trial_expired: 'Trial expired — please subscribe to continue',
    inactive: 'Subscription required',
  };
  return { ok: false, status, tier: user.tier || 'trial', message: messages[status] || 'Subscription required' };
}

export function priceIdFor(env, tier, plan) {
  const t = tier === 'trader' ? 'trader' : (tier === 'ia' ? 'ia' : null);
  const p = plan === 'annual' ? 'annual' : (plan === 'monthly' ? 'monthly' : null);
  if (!t || !p || !env) return null;
  if (t === 'trader' && p === 'annual') return env.STRIPE_TRADER_ANNUAL_PRICE || null;
  if (t === 'trader') return env.STRIPE_TRADER_MONTHLY_PRICE || null;
  if (p === 'annual') return env.STRIPE_ANNUAL_PRICE || null;
  return env.STRIPE_MONTHLY_PRICE || null;
}

export function tierPlanFromPrice(env, priceId) {
  if (!env || !priceId) return null;
  if (priceId === env.STRIPE_TRADER_ANNUAL_PRICE) return { tier: 'trader', plan: 'annual' };
  if (priceId === env.STRIPE_TRADER_MONTHLY_PRICE) return { tier: 'trader', plan: 'monthly' };
  if (priceId === env.STRIPE_ANNUAL_PRICE) return { tier: 'ia', plan: 'annual' };
  if (priceId === env.STRIPE_MONTHLY_PRICE) return { tier: 'ia', plan: 'monthly' };
  return null;
}

// Active / trialing / past_due subscribers change plans in the Customer Portal
// so a second Checkout session cannot stack another subscription. Everyone else
// goes through Checkout. A trial is attached only when they have never had a
// Stripe subscription — signup itself does not start a trial.
export function resolveBillingAction(user, tier, plan, env) {
  const priceId = priceIdFor(env, tier, plan);
  if (!priceId) return { error: 'Unknown plan' };
  const status = (user && user.subscription_status) || 'inactive';
  const hasSub = !!(user && user.stripe_subscription_id);
  const normalized = {
    tier: tier === 'trader' ? 'trader' : 'ia',
    plan: plan === 'annual' ? 'annual' : 'monthly',
  };
  if (hasSub && (status === 'active' || status === 'trialing' || status === 'past_due' || status === 'paused')) {
    return { kind: 'portal', priceId, grantTrial: false, ...normalized };
  }
  return { kind: 'checkout', priceId, grantTrial: !hasSub, ...normalized };
}

export function safeReturnUrl(raw, env) {
  const allowed = allowedOriginList(env);
  if (typeof raw === 'string' && raw.length > 0 && raw.length < 2000) {
    try {
      const u = new URL(raw);
      if ((u.protocol === 'https:' || u.protocol === 'http:') && allowed.includes(u.origin)) {
        return u.toString();
      }
    } catch { /* reject and fall through */ }
  }
  const origin = allowed[0] || 'https://n716739x.github.io';
  if (origin === 'https://n716739x.github.io') return origin + '/OptionsEdgePro/';
  return origin + '/';
}

function withCheckoutSessionParam(url) {
  const hashIdx = url.indexOf('#');
  const hash = hashIdx >= 0 ? url.slice(hashIdx) : '';
  const base = hashIdx >= 0 ? url.slice(0, hashIdx) : url;
  const join = base.includes('?') ? '&' : '?';
  return base + join + 'session_id={CHECKOUT_SESSION_ID}' + hash;
}

export const STRIPE_SIGNATURE_TOLERANCE_SEC = 300;

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const aa = a.toLowerCase();
  const bb = b.toLowerCase();
  if (!aa || aa.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < aa.length; i++) diff |= aa.charCodeAt(i) ^ bb.charCodeAt(i);
  return diff === 0;
}

// Stripe-Signature: t=<unix>,v1=<hex hmac sha256 of `${t}.${rawBody}`>
export async function verifyStripeSignature(rawBody, header, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!secret || !header || rawBody == null) return false;
  let timestamp = null;
  const v1 = [];
  for (const part of String(header).split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === 't') timestamp = v;
    else if (k === 'v1' && v) v1.push(v);
  }
  if (!timestamp || !v1.length || !/^\d+$/.test(timestamp)) return false;
  const ts = Number(timestamp);
  if (Math.abs(nowSec - ts) > STRIPE_SIGNATURE_TOLERANCE_SEC) return false;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(timestamp + '.' + rawBody));
  const expected = [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('');
  return v1.some(sig => timingSafeEqualHex(sig, expected));
}

export function mapStripeStatus(status) {
  switch (status) {
    case 'trialing': return 'trialing';
    case 'active': return 'active';
    case 'past_due':
    case 'unpaid': return 'past_due';
    case 'paused': return 'paused';
    case 'canceled':
    case 'cancelled':
    case 'incomplete':
    case 'incomplete_expired': return 'inactive';
    default: return null;
  }
}

function subscriptionPriceId(sub) {
  const item = sub && sub.items && sub.items.data && sub.items.data[0];
  if (!item || !item.price) return null;
  return typeof item.price === 'string' ? item.price : item.price.id;
}

async function findBillingUser(db, { userId, subscriptionId, customerId }) {
  if (userId) {
    const byId = await db.prepare('SELECT * FROM users WHERE id = ?').bind(userId).first();
    if (byId) return byId;
  }
  if (subscriptionId) {
    const bySub = await db.prepare('SELECT * FROM users WHERE stripe_subscription_id = ?').bind(subscriptionId).first();
    if (bySub) return bySub;
  }
  if (customerId) {
    return db.prepare('SELECT * FROM users WHERE stripe_customer_id = ?').bind(customerId).first();
  }
  return null;
}

async function setBilling(db, userId, fields) {
  const user = await db.prepare('SELECT * FROM users WHERE id = ?').bind(userId).first();
  if (!user) return null;
  const next = {
    stripe_customer_id: fields.stripe_customer_id !== undefined ? fields.stripe_customer_id : user.stripe_customer_id,
    stripe_subscription_id: fields.stripe_subscription_id !== undefined ? fields.stripe_subscription_id : user.stripe_subscription_id,
    subscription_status: fields.subscription_status !== undefined ? fields.subscription_status : user.subscription_status,
    plan: fields.plan !== undefined ? fields.plan : user.plan,
    tier: fields.tier !== undefined ? fields.tier : user.tier,
    trial_end: fields.trial_end !== undefined ? fields.trial_end : user.trial_end,
  };
  await db.prepare(
    'UPDATE users SET stripe_customer_id = ?, stripe_subscription_id = ?, subscription_status = ?, plan = ?, tier = ?, trial_end = ? WHERE id = ?'
  ).bind(
    next.stripe_customer_id, next.stripe_subscription_id, next.subscription_status,
    next.plan, next.tier, next.trial_end, userId
  ).run();
  return next;
}

async function defaultFetchSubscription(env, id) {
  if (!id || !env || !env.STRIPE_SECRET_KEY) return null;
  const res = await fetch('https://api.stripe.com/v1/subscriptions/' + encodeURIComponent(id), {
    headers: { 'Authorization': 'Basic ' + btoa(env.STRIPE_SECRET_KEY + ':') },
  });
  if (!res.ok) return null;
  return res.json();
}

async function stripeForm(env, path, params) {
  const res = await fetch('https://api.stripe.com/v1/' + path, {
    method: 'POST',
    headers: {
      'Authorization': 'Basic ' + btoa(env.STRIPE_SECRET_KEY + ':'),
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });
  let data = {};
  try { data = await res.json(); } catch { data = {}; }
  return { ok: res.ok, data };
}

function normalizeTierPlan(meta) {
  const tier = meta && meta.tier === 'trader' ? 'trader' : (meta && meta.tier === 'ia' ? 'ia' : null);
  const plan = meta && meta.plan === 'annual' ? 'annual' : (meta && meta.plan === 'monthly' ? 'monthly' : null);
  return { tier, plan };
}

async function applySubscriptionObject(db, env, sub) {
  const mapped = mapStripeStatus(sub && sub.status);
  if (!mapped || !sub) return;
  const user = await findBillingUser(db, {
    userId: sub.metadata && sub.metadata.user_id,
    subscriptionId: sub.id,
    customerId: sub.customer,
  });
  if (!user) return;
  const fromPrice = tierPlanFromPrice(env, subscriptionPriceId(sub));
  const meta = normalizeTierPlan(sub.metadata);
  const tier = meta.tier || (fromPrice && fromPrice.tier) || user.tier;
  const plan = meta.plan || (fromPrice && fromPrice.plan) || user.plan;
  const clearSub = mapped === 'inactive';
  await setBilling(db, user.id, {
    stripe_customer_id: sub.customer || user.stripe_customer_id,
    stripe_subscription_id: clearSub ? null : (sub.id || user.stripe_subscription_id),
    subscription_status: mapped,
    plan,
    tier,
    trial_end: mapped === 'trialing' ? (sub.trial_end || null) : (mapped === 'inactive' ? null : (sub.trial_end || user.trial_end)),
  });
}

export async function applyBillingEvent(db, event, env, opts = {}) {
  const fetchSubscription = opts.fetchSubscription || ((id) => defaultFetchSubscription(env, id));
  if (!event || !event.type || !event.data || !event.data.object) return;

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const userId = session.metadata && session.metadata.user_id;
    if (!userId) return;
    const meta = normalizeTierPlan(session.metadata);
    let tier = meta.tier || 'ia';
    let plan = meta.plan || 'monthly';
    let status = null;
    let trialEnd = null;
    if (session.subscription) {
      try {
        const sub = await fetchSubscription(session.subscription);
        if (sub) {
          status = mapStripeStatus(sub.status);
          if (sub.trial_end) trialEnd = sub.trial_end;
          const fromPrice = tierPlanFromPrice(env, subscriptionPriceId(sub));
          const subMeta = normalizeTierPlan(sub.metadata);
          if (subMeta.tier) tier = subMeta.tier;
          else if (fromPrice) tier = fromPrice.tier;
          if (subMeta.plan) plan = subMeta.plan;
          else if (fromPrice) plan = fromPrice.plan;
        }
      } catch { /* fall through to the session payment_status */ }
    }
    if (!status) {
      if (session.payment_status === 'no_payment_required') {
        status = 'trialing';
        trialEnd = trialEnd || (Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60);
      } else if (session.payment_status === 'paid') {
        status = 'active';
      } else {
        return;
      }
    }
    if (status === 'inactive') return;
    await setBilling(db, userId, {
      stripe_customer_id: session.customer || null,
      stripe_subscription_id: session.subscription || null,
      subscription_status: status,
      plan,
      tier,
      trial_end: status === 'trialing' ? trialEnd : null,
    });
    return;
  }

  if (event.type === 'customer.subscription.created' ||
      event.type === 'customer.subscription.updated' ||
      event.type === 'customer.subscription.deleted' ||
      event.type === 'customer.subscription.paused' ||
      event.type === 'customer.subscription.resumed') {
    const sub = event.data.object;
    if (event.type === 'customer.subscription.deleted') sub.status = 'canceled';
    if (event.type === 'customer.subscription.paused' && !mapStripeStatus(sub.status)) sub.status = 'paused';
    await applySubscriptionObject(db, env, sub);
    return;
  }

  if (event.type === 'invoice.payment_failed') {
    const invoice = event.data.object;
    const user = await findBillingUser(db, {
      customerId: invoice.customer,
      subscriptionId: invoice.subscription,
    });
    if (!user || user.subscription_status === 'inactive') return;
    await setBilling(db, user.id, { subscription_status: 'past_due' });
    return;
  }

  if (event.type === 'invoice.paid' || event.type === 'invoice.payment_succeeded') {
    const invoice = event.data.object;
    if ((invoice.amount_paid || 0) <= 0) return;
    const user = await findBillingUser(db, {
      customerId: invoice.customer,
      subscriptionId: invoice.subscription,
    });
    if (!user) return;
    if (user.subscription_status === 'past_due' || user.subscription_status === 'paused') {
      await setBilling(db, user.id, { subscription_status: 'active' });
    }
  }
}

// Feed gap: MarketData sometimes returns openInterest:0 for EVERY strike (OI publishes once daily and
// can drop out even while bid/ask/delta are live). On the dashboard hot path we only null it (no extra
// call — OI isn't scored here); the analyzer does the dated-request backfill where OI is actually shown.
function neutralOi(ch) {
  if (ch && Array.isArray(ch.openInterest) && ch.openInterest.length &&
      ch.openInterest.every(v => v == null || v === 0)) {
    ch.openInterest = ch.openInterest.map(() => null);
  }
  return ch;
}

// Split a combined-side chain (fetched without &side=) into {call, put} objects, so we can pull both
// sides in ONE request instead of two — halving the heaviest LEAPS calls under load. Returns null if
// the response can't be split (no `side` array), so the caller falls back to two side-filtered fetches.
function splitChainBySide(ch) {
  if (!ch || !Array.isArray(ch.strike) || !ch.strike.length ||
      !Array.isArray(ch.side) || ch.side.length !== ch.strike.length) return null;
  const keys = Object.keys(ch).filter(k => Array.isArray(ch[k]) && ch[k].length === ch.strike.length);
  const call = {}, put = {};
  keys.forEach(k => { call[k] = []; put[k] = []; });
  for (let i = 0; i < ch.strike.length; i++) {
    const dst = (String(ch.side[i]).toLowerCase() === 'put') ? put : call;
    keys.forEach(k => dst[k].push(ch[k][i]));
  }
  if (ch.s) { call.s = ch.s; put.s = ch.s; }
  return { call, put };
}

// ── Route handlers ────────────────────────────────────────────────────────────

// POST /auth/signup
export async function handleSignup(req, env) {
  const { email, password } = await req.json();
  if (!email || !password) return json({ error: 'Email and password required' }, 400);
  if (password.length < 8) return json({ error: 'Password must be at least 8 characters' }, 400);

  await initDB(env.DB);

  const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email.toLowerCase()).first();
  if (existing) return json({ error: 'An account with this email already exists' }, 409);

  const { hash, salt } = await hashPassword(password);
  const id = crypto.randomUUID();
  const sessionId = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);

  // No trial until Stripe Checkout completes. Abandoned checkout leaves the
  // account inactive and requireAuth will refuse data routes.
  await env.DB.prepare(
    'INSERT INTO users (id, email, password_hash, salt, created_at, subscription_status, trial_end, session_id, tier) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(id, email.toLowerCase(), hash, salt, now, 'inactive', null, sessionId, 'trial').run();

  const token = await signJWT(
    { sub: id, email: email.toLowerCase(), sid: sessionId, exp: now + 86400 * 30 },
    env.JWT_SECRET
  );

  return json({ token, email: email.toLowerCase(), status: 'inactive', access: false, hasBilling: false });
}

// POST /auth/login
export async function handleLogin(req, env) {
  const { email, password } = await req.json();
  if (!email || !password) return json({ error: 'Email and password required' }, 400);

  await initDB(env.DB);

  const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email.toLowerCase()).first();
  if (!user) return json({ error: 'Invalid email or password' }, 401);

  const { hash } = await hashPassword(password, user.salt);
  if (hash !== user.password_hash) return json({ error: 'Invalid email or password' }, 401);

  const now = Math.floor(Date.now() / 1000);
  const decision = accessDecision(user, now);
  if (decision.persistStatus && decision.persistStatus !== user.subscription_status) {
    await env.DB.prepare('UPDATE users SET subscription_status = ? WHERE id = ?').bind(decision.persistStatus, user.id).run();
    user.subscription_status = decision.persistStatus;
  }

  // Generate new session — invalidates any previous session
  const sessionId = crypto.randomUUID();
  await env.DB.prepare('UPDATE users SET session_id = ? WHERE id = ?').bind(sessionId, user.id).run();
  user.session_id = sessionId;

  const token = await signJWT(
    { sub: user.id, email: user.email, sid: sessionId, exp: now + 86400 * 30 },
    env.JWT_SECRET
  );

  return json(publicUser(user, decision, token));
}

function publicUser(user, decision, token) {
  return {
    token,
    email: user.email,
    status: decision.status,
    trialEnd: user.trial_end || null,
    plan: user.plan || null,
    tier: decision.tier,
    access: !!decision.ok,
    hasBilling: !!user.stripe_customer_id,
  };
}

// POST /auth/verify
async function handleVerify(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.replace('Bearer ', '');
  const payload = await verifyJWT(token, env.JWT_SECRET);
  if (!payload) return json({ valid: false }, 401);

  const gate = await requireUser(req, env);
  if (gate.error) return json({ valid: false }, 401);

  const now = Math.floor(Date.now() / 1000);
  const decision = accessDecision(gate.user, now);
  if (decision.persistStatus && decision.persistStatus !== gate.user.subscription_status) {
    await env.DB.prepare('UPDATE users SET subscription_status = ? WHERE id = ?').bind(decision.persistStatus, gate.user.id).run();
    gate.user.subscription_status = decision.persistStatus;
  }

  const body = publicUser(gate.user, decision, null);
  delete body.token;
  return json({ valid: true, ...body });
}

async function openBillingPortal(env, user, returnUrl, priceId) {
  if (!user.stripe_customer_id) return { error: 'No billing account yet. Subscribe first.', status: 400 };
  let itemId = null;
  if (priceId && user.stripe_subscription_id) {
    try {
      const sub = await defaultFetchSubscription(env, user.stripe_subscription_id);
      itemId = sub && sub.items && sub.items.data && sub.items.data[0] && sub.items.data[0].id;
    } catch { itemId = null; }
  }
  const params = new URLSearchParams({
    customer: user.stripe_customer_id,
    return_url: returnUrl,
  });
  if (priceId && itemId && user.stripe_subscription_id) {
    params.set('flow_data[type]', 'subscription_update_confirm');
    params.set('flow_data[subscription_update_confirm][subscription]', user.stripe_subscription_id);
    params.set('flow_data[subscription_update_confirm][items][0][id]', itemId);
    params.set('flow_data[subscription_update_confirm][items][0][price]', priceId);
    params.set('flow_data[after_completion][type]', 'redirect');
    params.set('flow_data[after_completion][redirect][return_url]', returnUrl);
  }
  const session = await stripeForm(env, 'billing_portal/sessions', params);
  if (!session.ok || !session.data.url) {
    return { error: (session.data.error && session.data.error.message) || 'Could not open billing portal', status: 502 };
  }
  return { url: session.data.url };
}

// POST /stripe/checkout
// New subscribers get a Checkout session for the requested tier and period.
// Someone who already has a subscription gets a Customer Portal session aimed
// at that same price, so Upgrade cannot silently bill IA monthly or stack a
// second subscription. The 7-day trial is a Stripe subscription trial, and
// only for a customer who has never had a subscription.
export async function handleCheckout(req, env) {
  const gate = await requireUser(req, env);
  if (gate.error) return gate.error;
  const user = gate.user;

  let body = {};
  try { body = await req.json(); } catch { body = {}; }
  const action = resolveBillingAction(user, body.tier, body.plan, env);
  if (action.error) return json({ error: action.error }, 400);
  if (!env.STRIPE_SECRET_KEY) return json({ error: 'Billing is not configured' }, 500);

  const successUrl = safeReturnUrl(body.successUrl, env);
  const cancelUrl = safeReturnUrl(body.cancelUrl, env);

  if (action.kind === 'portal') {
    const portal = await openBillingPortal(env, user, successUrl, action.priceId);
    if (portal.error) return json({ error: portal.error }, portal.status || 400);
    return json({ url: portal.url, via: 'portal' });
  }

  const params = new URLSearchParams({
    mode: 'subscription',
    'line_items[0][price]': action.priceId,
    'line_items[0][quantity]': '1',
    success_url: withCheckoutSessionParam(successUrl),
    cancel_url: cancelUrl,
    'metadata[user_id]': user.id,
    'metadata[tier]': action.tier,
    'metadata[plan]': action.plan,
    'subscription_data[metadata][user_id]': user.id,
    'subscription_data[metadata][tier]': action.tier,
    'subscription_data[metadata][plan]': action.plan,
  });
  if (action.grantTrial) params.set('subscription_data[trial_period_days]', '7');
  if (user.stripe_customer_id) params.set('customer', user.stripe_customer_id);
  else params.set('customer_email', user.email);

  const session = await stripeForm(env, 'checkout/sessions', params);
  if (!session.ok || !session.data.url) {
    return json({ error: (session.data.error && session.data.error.message) || 'Stripe error' }, 502);
  }
  return json({ url: session.data.url, via: 'checkout' });
}

// POST /stripe/portal — manage card, cancel, or switch plan
export async function handlePortal(req, env) {
  const gate = await requireUser(req, env);
  if (gate.error) return gate.error;
  if (!env.STRIPE_SECRET_KEY) return json({ error: 'Billing is not configured' }, 500);
  let body = {};
  try { body = await req.json(); } catch { body = {}; }
  const portal = await openBillingPortal(env, gate.user, safeReturnUrl(body.returnUrl, env), null);
  if (portal.error) return json({ error: portal.error }, portal.status || 400);
  return json({ url: portal.url });
}

// POST /stripe/webhook
export async function handleWebhook(req, env, opts = {}) {
  const body = await req.text();
  const sig = req.headers.get('stripe-signature');
  const nowSec = opts.nowSec != null ? opts.nowSec : Math.floor(Date.now() / 1000);
  const ok = await verifyStripeSignature(body, sig, env && env.STRIPE_WEBHOOK_SECRET, nowSec);
  if (!ok) return new Response('Invalid signature', { status: 400, headers: responseCors });

  let event;
  try {
    event = JSON.parse(body);
  } catch {
    return new Response('Invalid JSON', { status: 400, headers: responseCors });
  }

  await initDB(env.DB);
  try {
    await applyBillingEvent(env.DB, event, env, opts);
  } catch (err) {
    console.error('Stripe webhook failed:', err && err.message ? err.message : err);
    return new Response('Webhook handler failed', { status: 500, headers: responseCors });
  }
  return new Response('ok', { status: 200, headers: responseCors });
}

// ── Existing proxy logic (preserve all current functionality) ─────────────────

// MarketData.app API token (options chain data) — provided via env.MD_TOKEN (Cloudflare secret)

// ── Response cache (shared across all users within same isolate) ──────────────
// In-memory Map cache: all requests in the same Worker isolate share this.
// Cloudflare Workers keep isolates alive for seconds to minutes between
// requests, so high-traffic periods get excellent cache hit rates.
const CACHE_TTL_STOCK = 5 * 60 * 1000;   // 5 minutes for stock quotes/MR
const CACHE_TTL_OPTIONS_MARKET = 5 * 60 * 1000; // option chains/expirations while US options trade (CT)
const CACHE_TTL_OPTIONS_OFF = 15 * 60 * 1000; // off-hours: save MarketData quota
const CACHE_TTL_CANDLES = 4 * 60 * 60 * 1000; // daily candles: SMA-200 + ATR, 1 credit
const CACHE_TTL_EARNINGS = 24 * 60 * 60 * 1000;
const responseCache = new Map(); // key -> { data, contentType, status, expires }

// Mon–Fri 8:30 AM – 3:00 PM Central (same window the dashboard clock uses).
export function isOptionsMarketHoursCT(now = new Date()) {
  const offset = (() => {
    const month = now.getUTCMonth() + 1;
    return (month > 3 && month < 11) ? -5 : -6; // CDT : CST
  })();
  const ct = new Date(now.getTime() + offset * 3600000);
  const dow = ct.getUTCDay();
  if (dow === 0 || dow === 6) return false;
  const mins = ct.getUTCHours() * 60 + ct.getUTCMinutes();
  return mins >= 8 * 60 + 30 && mins < 15 * 60;
}

export function optionsDataCacheTtl(now = new Date()) {
  return isOptionsMarketHoursCT(now) ? CACHE_TTL_OPTIONS_MARKET : CACHE_TTL_OPTIONS_OFF;
}

export function optionsChainCacheTtl(now = new Date()) {
  return optionsDataCacheTtl(now);
}

function ttlForUrl(proxyUrl, now = new Date()) {
  let path = String(proxyUrl || '');
  try { path = new URL(proxyUrl).pathname; } catch { /* keep raw */ }
  if (path.includes('/stocks/candles/')) return CACHE_TTL_CANDLES;
  if (path.includes('/stocks/earnings') || path.endsWith('/earnings') || path.endsWith('/earnings_calendar')) return CACHE_TTL_EARNINGS;
  if (path.includes('/options/chain/')) return optionsChainCacheTtl(now);
  if (path.includes('/options/')) return optionsDataCacheTtl(now);
  return CACHE_TTL_STOCK;
}
const MAX_STALE = 24 * 60 * 60 * 1000; // serve stale-on-quota up to 24h old, then give up

function getCached(key) {
  const entry = responseCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expires) return null; // not fresh — but keep it for quota fallback
  return entry;
}
// Last-known value regardless of freshness (used only when upstream is quota-limited).
function getStale(key) {
  const entry = responseCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expires + MAX_STALE) { responseCache.delete(key); return null; }
  return entry;
}

function putCache(key, data, contentType, status, ttl) {
  // Cap cache size at 500 entries to prevent memory issues
  if (responseCache.size > 500) {
    const oldest = responseCache.keys().next().value;
    responseCache.delete(oldest);
  }
  responseCache.set(key, { data, contentType, status, expires: Date.now() + ttl });
}

// Identity only. Checkout and the billing portal stay reachable when the
// subscription is inactive so a user can pay. Data routes use requireAuth.
export async function requireUser(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.replace(/^Bearer\s+/i, '');
  const payload = await verifyJWT(token, env.JWT_SECRET);
  if (!payload || !payload.sub) return { error: json({ error: 'Unauthorized — please log in' }, 401) };

  await initDB(env.DB);
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.sub).first();
  if (!user) return { error: json({ error: 'Unauthorized — please log in' }, 401) };

  if (payload.sid && user.session_id && user.session_id !== payload.sid) {
    return { error: json({ error: 'Session expired — your account was logged in elsewhere. Please log in again.' }, 403) };
  }
  return { payload, user };
}

// Subscription gate. The JWT identifies the user; D1 decides if they still have access.
export async function requireAuth(req, env) {
  const base = await requireUser(req, env);
  if (base.error) return base;

  const now = Math.floor(Date.now() / 1000);
  const decision = accessDecision(base.user, now);
  if (decision.persistStatus && decision.persistStatus !== base.user.subscription_status) {
    await env.DB.prepare('UPDATE users SET subscription_status = ? WHERE id = ?')
      .bind(decision.persistStatus, base.user.id).run();
    base.user.subscription_status = decision.persistStatus;
  }
  if (!decision.ok) return { error: json({ error: decision.message }, 402) };
  return { payload: base.payload, user: base.user, decision };
}

const TD_HOST = 'api.twelvedata.com';
const MD_HOST = 'api.marketdata.app';
const TD_ENDPOINTS = new Set(['quote', 'time_series', 'sma', 'atr', 'earnings', 'earnings_calendar']);
const TD_PARAMS = new Set([
  'symbol', 'interval', 'outputsize', 'time_period', 'prepost', 'timezone', 'country',
  'start_date', 'end_date', 'exchange', 'mic_code', 'format', 'dp', 'order', 'date', 'type',
]);
const MD_PARAMS = new Set([
  'side', 'expiration', 'date', 'dte', 'strike', 'range', 'from', 'to', 'strikeLimit',
  '52week', 'extended', 'countback', 'mode', 'maxage',
]);

// Rebuild the upstream URL from an allowlist. Vendor keys are attached only
// after the parsed hostname is exactly that vendor — a query string that merely
// contains the vendor name never receives a key.
function classifyMdPath(raw) {
  const opt = raw.match(/^options\/(chain|expirations)\/([A-Za-z0-9.\-]{1,15})\/?$/);
  if (opt) return '/v1/options/' + opt[1] + '/' + opt[2].toUpperCase() + '/';
  const quote = raw.match(/^stocks\/quotes\/([A-Za-z0-9.\-]{1,15})\/?$/);
  if (quote) return '/v1/stocks/quotes/' + quote[1].toUpperCase() + '/';
  const candle = raw.match(/^stocks\/candles\/(D|W|M|H|1D|1W|1M|1H|4H|\d+H)\/([A-Za-z0-9.\-]{1,15})\/?$/);
  if (candle) return '/v1/stocks/candles/' + candle[1] + '/' + candle[2].toUpperCase() + '/';
  const earn = raw.match(/^stocks\/earnings\/([A-Za-z0-9.\-]{1,15})\/?$/);
  if (earn) return '/v1/stocks/earnings/' + earn[1].toUpperCase() + '/';
  return null;
}

export function buildUpstreamUrl({ target, mdPath, searchParams, env }) {
  if (mdPath) {
    const raw = String(mdPath);
    if (/[\\:@?#]|:\/\/|\.\./.test(raw)) return { error: 'Path not allowed' };
    const path = classifyMdPath(raw);
    if (!path) return { error: 'Path not allowed' };
    if (!env || !env.MD_TOKEN) return { error: 'Market data is not configured' };
    const params = new URLSearchParams();
    const src = searchParams || new URLSearchParams();
    for (const [k, v] of src.entries()) {
      if (k === 'path' || k === 'url' || k.toLowerCase() === 'token' || k.toLowerCase() === 'apikey') continue;
      if (!MD_PARAMS.has(k)) continue;
      params.append(k, v);
    }
    params.set('token', env.MD_TOKEN);
    const url = new URL('https://' + MD_HOST + path);
    url.search = params.toString();
    if (url.hostname !== MD_HOST) return { error: 'Host not allowed' };
    return { url: url.toString(), host: MD_HOST };
  }

  if (!target) return { error: 'Missing url or path param' };
  let parsed;
  try { parsed = new URL(target); } catch { return { error: 'Invalid url' }; }
  if (parsed.protocol !== 'https:') return { error: 'Host not allowed' };
  if (parsed.username || parsed.password) return { error: 'Host not allowed' };
  if (parsed.hostname !== TD_HOST) return { error: 'Host not allowed' };
  if (parsed.port && parsed.port !== '443') return { error: 'Host not allowed' };
  const endpoint = parsed.pathname.replace(/^\/+|\/+$/g, '');
  if (!TD_ENDPOINTS.has(endpoint)) return { error: 'Endpoint not allowed' };
  if (!env || !env.TD_KEY) return { error: 'Market data is not configured' };
  const clean = new URL('https://' + TD_HOST + '/' + endpoint);
  for (const [k, v] of parsed.searchParams.entries()) {
    const key = k.toLowerCase();
    if (key === 'apikey' || key === 'token') continue;
    if (!TD_PARAMS.has(k)) continue;
    clean.searchParams.append(k, v);
  }
  clean.searchParams.set('apikey', env.TD_KEY);
  if (clean.hostname !== TD_HOST) return { error: 'Host not allowed' };
  return { url: clean.toString(), host: TD_HOST };
}

function proxyResponse(body, status, contentType, cacheHeader) {
  return new Response(body, {
    status,
    headers: { ...responseCors, 'Content-Type': contentType || 'application/json', 'X-Cache': cacheHeader },
  });
}

export async function handleProxy(req, env) {
  const url = new URL(req.url);
  const target = url.searchParams.get('url');
  const mdPath = url.searchParams.get('path');
  if (!target && !mdPath) return json({ error: 'Missing url or path param' }, 400);

  const authCheck = await requireAuth(req, env);
  if (authCheck.error) return authCheck.error;

  const built = buildUpstreamUrl({ target, mdPath, searchParams: url.searchParams, env });
  if (built.error || !built.url) return json({ error: built.error || 'Host not allowed' }, 400);
  const proxyUrl = built.url;

  const got = await readThroughCache(proxyUrl);
  if (got.status >= 300 && got.status < 400) {
    return json({ error: 'Upstream redirect blocked' }, 502);
  }
  if (got.status === 200 || got.status === 203) {
    return proxyResponse(got.text, got.status, got.contentType, got.cacheHeader || 'MISS');
  }
  if (got.status === 402 || got.status === 429) {
    const stale = getStale(upstreamCacheKey(got.url || proxyUrl)) || getStale(upstreamCacheKey(proxyUrl));
    if (stale) return proxyResponse(stale.data, stale.status, stale.contentType, 'STALE-QUOTA');
  }
  return json({ error: 'Upstream request failed', status: got.status }, got.status === 402 || got.status === 429 ? got.status : 502);
}

// ── Scoring engine (server-side — IP protection) ─────────────────────────────

// TwelveData API key — provided via env.TD_KEY (Cloudflare secret)

// Hardcoded upcoming earnings — last resort when APIs fail (estimated unless noted).
export const EARNINGS_FALLBACK = {
  TSLA: { date: '2027-01-27', estimated: true },
  NVDA: { date: '2027-02-24', estimated: true },
  AMD: { date: '2027-02-02', estimated: true },
  MRVL: { date: '2027-03-04', estimated: true },
  PLTR: { date: '2027-02-01', estimated: true },
  ALAB: { date: '2027-02-09', estimated: true },
  AVGO: { date: '2027-03-03', estimated: false },
  MU: { date: '2027-03-24', estimated: true },
  GOOG: { date: '2027-02-03', estimated: true },
};

// Run an async fn over items with a bounded concurrency (keeps the dashboard
// scan from firing every ticker's option-chain calls at once and rate-limiting).
const SCORE_TICKER_TIMEOUT_MS = 45000;
/** Cap 4H S/R candle load so tickers that miss 4H and fall back to 1H extended cannot burn the whole score budget (seen on MU). */
const SCORE_FOUR_H_SR_BUDGET_MS = 12000;

function scoreTickerTimeoutError(ticker) {
  const err = new Error(`Scoring timed out for ${ticker}`);
  err.code = 'score_timeout';
  return err;
}

async function withScoreTimeout(promise, ticker) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(scoreTickerTimeoutError(ticker)), SCORE_TICKER_TIMEOUT_MS);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let idx = 0;
  async function worker() {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await fn(items[i], i);
    }
  }
  const workers = [];
  for (let w = 0; w < Math.min(limit, items.length); w++) workers.push(worker());
  await Promise.all(workers);
  return results;
}

// A real IA-Mean-Reversion reading is a finite number. null / blank / NaN / Infinity are unset.
function finiteMr(v) {
  if (v == null || v === '') return null;
  const n = typeof v === 'number' ? v : Number(String(v).trim());
  return Number.isFinite(n) ? n : null;
}
// MR criterion: null when there is no real reading (never a fake pass/fail).
function mrAtMost(mr, bound) {
  const n = finiteMr(mr);
  return n == null ? null : n <= bound;
}

// Restrict an option chain to "round" strikes so the MSL never picks an off-round strike
// (e.g. 325/335 beside the 320/330/340 ladder). Mirrors frontend mslFilterRoundStrikes:
// largest increment (10, then 5) that leaves ≥6 strikes and prunes some; else untouched.
function mslFilterRoundStrikes(chain, price) {
  if (!chain || !Array.isArray(chain.strike) || !chain.strike.length) return chain;
  const strikes = chain.strike.filter(s => s != null);
  const isMult = (s, g) => Math.abs(s / g - Math.round(s / g)) < 1e-6;
  let chosen = 0;
  for (const g of [10, 5]) {
    const n = strikes.filter(s => isMult(s, g)).length;
    if (n >= 6 && n < strikes.length) { chosen = g; break; }
  }
  if (!chosen) return chain;
  const keep = [];
  for (let i = 0; i < chain.strike.length; i++) {
    if (chain.strike[i] != null && isMult(chain.strike[i], chosen)) keep.push(i);
  }
  const out = {};
  Object.keys(chain).forEach(k => {
    out[k] = Array.isArray(chain[k]) && chain[k].length === chain.strike.length
      ? keep.map(idx => chain[k][idx])
      : chain[k];
  });
  return out;
}

function dteFromStr(dateStr, now) {
  if (!dateStr) return null;
  const parts = String(dateStr).split('-');
  if (parts.length !== 3) return null;
  const exp = Date.UTC(parseInt(parts[0], 10), parseInt(parts[1], 10) - 1, parseInt(parts[2], 10));
  if (Number.isNaN(exp)) return null;
  const base = now ? new Date(now) : new Date();
  const todayUTC = Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate());
  return Math.round((exp - todayUTC) / 86400000);
}

function isThirdFriday(dateStr) {
  const d = new Date(dateStr + 'T00:00:00Z');
  if (d.getUTCDay() !== 5) return false;
  const day = d.getUTCDate();
  return day >= 15 && day <= 21;
}

// Standard monthly OPEX is the 3rd Friday. MarketData lists that contract on the
// Thursday settlement date; shifting it forward one day lands on the broker Friday.
function isMonthlyOpex(dateStr) {
  if (isThirdFriday(dateStr)) return true;
  const parts = String(dateStr || '').split('-');
  if (parts.length !== 3) return false;
  const d = new Date(Date.UTC(parseInt(parts[0], 10), parseInt(parts[1], 10) - 1, parseInt(parts[2], 10)));
  if (Number.isNaN(d.getTime()) || d.getUTCDay() !== 4) return false;
  d.setUTCDate(d.getUTCDate() + 1);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  return isThirdFriday(y + '-' + m + '-' + dd);
}

// Income CSP/CC duration. Every expiration — weekly or 3rd-Friday monthly — is
// strict 30–45 DTE. There is no 27–50 monthly grace window.
export function incomeDtePass(dte, _expiry) {
  void _expiry;
  if (dte == null || !Number.isFinite(Number(dte))) return null;
  const n = Number(dte);
  return n >= 30 && n <= 45;
}

// Expirations outside [minDTE, maxDTE] are ignored. A 3rd-Friday monthly that is
// already inside the window is preferred; it does not widen the window.
function pickExpiryByLiquidity(candidates, oiByExpiry) {
  if (!candidates.length) return null;
  if (!oiByExpiry || typeof oiByExpiry !== 'object') return candidates[0];
  const scored = candidates.slice().sort((a, b) => {
    const oa = Number(oiByExpiry[a]);
    const ob = Number(oiByExpiry[b]);
    const na = Number.isFinite(oa) ? oa : -1;
    const nb = Number.isFinite(ob) ? ob : -1;
    if (nb !== na) return nb - na;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  return scored[0];
}

export function findBestExpiry(expirations, minDTE, maxDTE, opts) {
  const list = Array.isArray(expirations) ? expirations : [];
  const now = opts && opts.now != null ? opts.now : undefined;
  const oiByExpiry = opts && opts.oiByExpiry;
  const dteOf = (e) => dteFromStr(e, now);
  const inRange = (e, lo, hi) => {
    const d = dteOf(e);
    return d !== null && d >= lo && d <= hi;
  };
  const candidates = list.filter(e => inRange(e, minDTE, maxDTE));
  const monthly = candidates.filter(isMonthlyOpex);
  if (monthly.length > 0) return pickExpiryByLiquidity(monthly, oiByExpiry);
  if (candidates.length > 0) return pickExpiryByLiquidity(candidates, oiByExpiry);
  return null;
}

// true = earnings before expiry, false = confident next earnings is after expiry,
// null = UNKNOWN (no date, or the stored date is already in the past → next one unknown).
function earningsBeforeExpiry(ticker, expiryStr, todayStr) {
  const row = EARNINGS_FALLBACK[String(ticker || '').toUpperCase()];
  if (!row || !row.date) return null;
  const eDate = row.date;
  if (todayStr && eDate < todayStr) return null;
  if (!todayStr) {
    const today = ymdUTC(new Date());
    if (eDate < today) return null;
  }
  return eDate < expiryStr;
}

// Letter cutoffs match the dashboard: A≥85 B≥70 C≥55 D≥40.
export function scoreToGrade(score, total) {
  const pct = total > 0 ? score / total : 0;
  if (pct >= 0.85) return 'A';
  if (pct >= 0.70) return 'B';
  if (pct >= 0.55) return 'C';
  if (pct >= 0.40) return 'D';
  return 'F';
}

// MR pill label — keep in sync with the dashboard gradeSnapshot / buildColCard logic.
export function mrActionLabel({
  structureStrong, mrPass, hasMr, mrStale, entryBlocked,
}) {
  if (!hasMr) return 'CONFIRM MR';
  const blocked = !!entryBlocked;
  if (structureStrong && mrPass && !mrStale && !blocked) return 'ENTRY READY';
  if (structureStrong && (mrStale || !mrPass || blocked)) return 'WAIT FOR MR';
  return null;
}

// Ideal only when the letter is A and timing/entry gates say ENTRY READY (never structure-only).
export function structureBadgeBand({
  structScore, structTotal, grade, action, score, total,
}) {
  const s = Math.max(0, Number(structScore) || 0);
  const t = Math.max(0, Number(structTotal) || 0);
  const pct = t > 0 ? s / t : 0;
  const foldedScore = score != null ? score : s;
  const foldedTotal = total != null ? total : t;
  if (grade === 'A' && action === 'ENTRY READY') {
    return { cls: 'badge-ideal', txt: 'IDEAL \u00b7 ' + foldedScore + '/' + foldedTotal };
  }
  if (pct >= 0.40) return { cls: 'badge-watch', txt: 'WATCH \u00b7 ' + s + '/' + t };
  return { cls: 'badge-notready', txt: 'WAIT \u00b7 ' + s + '/' + t };
}

// Every scored pill is one Laura OG rule (2 points). App quality checks are not
// scored. Equal weights keep the letter cutoffs on whole-pill boundaries:
//   4 pills → 100% A, 75% B, 50% D, 25% F
//   5 pills → 100% A, 80% B, 60% C, 40% D, 20% F
// MR is also an A-grade gate: unset or failing caps the letter at B.
export const GRADE_PTS = { og: 2 };

const GRADE_RANK = { A: 5, B: 4, C: 3, D: 2, F: 1 };
export function capGrade(g, maxG) {
  if (!g || !maxG) return g || '';
  return (GRADE_RANK[g] || 0) > (GRADE_RANK[maxG] || 0) ? maxG : g;
}

// Unset or failing MR cannot be an A. A passing reading leaves the letter alone.
export function applyMrGate(grade, mrPass) {
  if (!grade) return grade;
  if (mrPass === true) return grade;
  return capGrade(grade, 'B');
}

export function mrPasses(mr, direction, threshold) {
  const n = finiteMr(mr);
  if (n == null) return null;
  if (direction === 'call') return n >= (threshold == null ? 2 : threshold);
  return n <= (threshold == null ? -2 : threshold);
}

// MR freshness: shared 4H extended-hours schedule (mr-4h-schedule.mjs).
import {
  MR_4H_CLOSES_ET,
  MR_STALE_MS,
  MR_CLOSE_GRACE_MS,
  latestClosedUs4hBarOpenMs,
  latestClosedUs4hBarCloseMs,
  latestClosed4hBarCloseMs,
  nextUs4hBarCloseMs,
  formatMrPendingCt,
  formatMrCandleCloseCt,
  mrBarCloseMsFromKey,
  isMrStale,
} from './mr-4h-schedule.mjs';
import {
  emaFromCloses,
  loadFourHourExtendedCandles,
  resolveLauraLevels,
} from './support-resistance.mjs';
import {
  mrPassesBuyAGradeGate,
  mrBuyAGradeCriterion,
  MR_BUY_A_HEADLINE_NEED,
} from './mr-a-grade-gate.mjs';
import {
  handleBrokerageStatus,
  handleBrokerageConnect,
  handleBrokerageAccounts,
  handleBrokerageHoldings,
  handleBrokerageDisconnect,
  handleHoldingAlertsList,
  handleHoldingAlertsCreate,
  handleHoldingAlertsUpdate,
  handleHoldingAlertsDelete,
  handleHoldingAlertEventsMarkRead,
  handleHoldingRollEvaluate,
  handleHoldingGroupsList,
  handleHoldingGroupsSave,
  handleHoldingGroupsDelete,
  runHoldingAlertCron,
} from './brokerage.mjs';
import {
  handleSmsAlertsGet,
  handleSmsAlertsPut,
  handleSmsAlertsSend,
  handleSmsInbound,
} from './a-grade-sms.mjs';
import { pickDeepItmCall5050, pickMslPutSpread } from './msl-app-pick.mjs';
import { evaluateCallIntrinsicExtrinsic } from './msl-call-ie.mjs';
import { evaluateRiskVsStockPct, riskVsStockPctFromRiskPerShare } from './msl-risk-stock.mjs';
import {
  MSL_LEAPS_MIN_DTE,
  SYNTH_LEAPS_MIN_DTE,
  pickLeapsByGradeCompare,
  formatLeapsCompareSummary,
  formatLeapsCompareWhyLines,
  topTwoExpiries,
  maxListedDte,
  noLeapsAvailabilityMessage,
} from './leaps-expiry-compare.mjs';
import {
  expiryDisplayBroker,
  matchApiExpiry,
  chainExpirationParam,
} from './options-expiry-api.mjs';
export { expiryDisplayBroker, matchApiExpiry, chainExpirationParam } from './options-expiry-api.mjs';
import {
  attachOpenMrToScore,
  createOpenMrCaptureBudget,
} from './mr-open-snapshot-worker.mjs';
import { isOpenMrDisplayEnabled } from './open-mr-config.mjs';
import {
  attachScoresBudgetToEnv,
  budgetSpend,
  createScoresInvocationBudget,
  isSubrequestLimitError,
  needsSubrequestCacheFallback,
  partitionScoresRequest,
  shouldPreferScoreCache,
  stripMisleadingLeapsUnavailable,
  SCORES_MAX_TICKERS_PER_REQUEST,
} from './scores-invocation-budget.mjs';
export {
  SCORES_MAX_TICKERS_PER_REQUEST,
  partitionScoresRequest,
  createScoresInvocationBudget,
} from './scores-invocation-budget.mjs';
import { runIaMrCalibration, MR_IA_CALIB_TICKERS } from './mr-ia-calibration.mjs';
import { runIaMrCalibrationCron } from './mr-ia-calibration-cron.mjs';
export {
  MR_4H_CLOSES_ET,
  MR_STALE_MS,
  MR_CLOSE_GRACE_MS,
  latestClosedUs4hBarOpenMs,
  latestClosedUs4hBarCloseMs,
  latestClosed4hBarCloseMs,
  nextUs4hBarCloseMs,
  formatMrPendingCt,
  formatMrCandleCloseCt,
  mrBarCloseMsFromKey,
  isMrStale,
};
export const CC_MIN_OTM_PCT = 0.02;

export function mrEffectivePass(mr, direction, mrRecord, nowMs, levelCtx) {
  const n = finiteMr(mr);
  if (n == null) return null;
  if (isMrStale(mrRecord || {}, nowMs)) return false;
  if (direction === 'call') return mrPasses(n, direction);
  const ctx = levelCtx || {};
  return mrPassesBuyAGradeGate(n, ctx.price, ctx.sma200, ctx.support);
}

// null pass = unknown, omitted from both numerator and denominator.
export function flagPoint(pass, weight, isMr) {
  if (pass !== true && pass !== false) return null;
  return { earned: pass ? weight : 0, weight, mr: !!isMr };
}

export function sumGradeParts(parts) {
  let score = 0, total = 0;
  for (const p of parts) {
    if (!p) continue;
    score += p.earned;
    total += p.weight;
  }
  return { score, total };
}

export function gradeFromParts(parts, mrPass, caps) {
  const folded = sumGradeParts(parts);
  let g = folded.total > 0 ? scoreToGrade(folded.score, folded.total) : '';
  for (const c of caps || []) g = capGrade(g, c);
  g = applyMrGate(g, mrPass);
  const struct = sumGradeParts((parts || []).filter(p => p && !p.mr));
  return {
    score: folded.score,
    total: folded.total,
    grade: g,
    structScore: struct.score,
    structTotal: struct.total,
    mrPass: mrPass === true ? true : (mrPass === false ? false : null),
  };
}

// CSP income: breakeven (strike − premium) at or below support OR the daily 200 SMA.
// Either level is enough. Missing levels are skipped; both missing → unknown.
function finiteLevel(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function cspBreakevenPass(strike, premium, sma200, support) {
  const s = finiteLevel(strike), p = finiteLevel(premium);
  if (s == null || p == null) return null;
  const be = s - p;
  const levels = [finiteLevel(sma200), finiteLevel(support)].filter(v => v != null);
  if (!levels.length) return null;
  return levels.some(level => be <= level);
}

// Unscored covered-call flag: daily 200 SMA at or above the strike. Not a pill.
export function ccStrikeSmaPass(strike, sma200) {
  if (strike == null || sma200 == null || strike === '' || sma200 === '') return null;
  const k = Number(strike), m = Number(sma200);
  if (!Number.isFinite(k) || !Number.isFinite(m)) return null;
  return m >= k;
}

// Covered call passes when the strike is within 3% under resistance, at it, or above it.
export const CC_RESIST_BAND = 0.03;
/** Resistance/support counts as "near" spot for 30–45 DTE income strike selection (~10% band). */
export const CC_RESISTANCE_NEAR_PCT = 0.10;
export const CSP_SUPPORT_NEAR_PCT = 0.10;
/** When no nearby S/R, pick a listed strike in this OTM % band (best credit / tightest spread). */
export const CC_OTM_FALLBACK_MIN_PCT = 0.05;
export const CC_OTM_FALLBACK_MAX_PCT = 0.08;
export const CSP_OTM_FALLBACK_MIN_PCT = 0.05;
export const CSP_OTM_FALLBACK_MAX_PCT = 0.08;
/** YOUR TRADE income gates — thin premium or wide spread blocks READY and caps letter at B. */
export const INCOME_THIN_PREM_PCT_OF_PRICE = 0.005;
export const INCOME_THIN_PREM_ABS = 0.25;
export const INCOME_TRADE_WIDE_SPREAD_PCT = 25;

export function levelNearAbove(price, level, nearPct) {
  const px = finiteLevel(price);
  const lv = finiteLevel(level);
  if (px == null || lv == null || px <= 0) return null;
  if (lv <= px) return false;
  const band = nearPct == null ? CC_RESISTANCE_NEAR_PCT : Number(nearPct);
  if (!Number.isFinite(band)) return null;
  return lv <= px * (1 + band);
}

export function levelNearBelow(price, level, nearPct) {
  const px = finiteLevel(price);
  const lv = finiteLevel(level);
  if (px == null || lv == null || px <= 0) return null;
  if (lv >= px) return false;
  const band = nearPct == null ? CSP_SUPPORT_NEAR_PCT : Number(nearPct);
  if (!Number.isFinite(band)) return null;
  return lv >= px * (1 - band);
}

export function incomePremiumThin(premium, price) {
  const p = finiteLevel(premium);
  const px = finiteLevel(price);
  if (p == null || px == null || px <= 0) return null;
  return p < INCOME_THIN_PREM_ABS || (p / px) < INCOME_THIN_PREM_PCT_OF_PRICE;
}

export function incomeSpreadWide(bid, ask, mid) {
  const b = finiteLevel(bid);
  const a = finiteLevel(ask);
  const m = finiteLevel(mid);
  if (b == null || a == null || m == null || m <= 0) return null;
  const spreadPct = (a - b) / m * 100;
  return spreadPct > INCOME_TRADE_WIDE_SPREAD_PCT;
}

export function incomeTradeLetterCaps({ thinPremium, wideSpread }) {
  const caps = [];
  if (thinPremium === true || wideSpread === true) caps.push('B');
  return caps;
}

export function incomeTradeBlocksReady({ thinPremium, wideSpread }) {
  return thinPremium === true || wideSpread === true;
}

export function ccPremiumReturnPct(premium, price) {
  const p = finiteLevel(premium);
  const px = finiteLevel(price);
  if (p == null || px == null || px <= 0) return null;
  return p / px * 100;
}

export function annualizeIncomeReturnPct(returnPct, dte) {
  const r = finiteLevel(returnPct);
  const d = Number(dte);
  if (r == null || !Number.isFinite(d) || d <= 0) return null;
  return r * (365 / d);
}

export function ccCalledAwayReturnPct(strike, premium, price) {
  const k = finiteLevel(strike);
  const p = finiteLevel(premium);
  const px = finiteLevel(price);
  if (k == null || p == null || px == null || px <= 0) return null;
  return ((k - px) + p) / px * 100;
}

function spreadPctOfMid(bid, ask, mid) {
  const b = finiteLevel(bid);
  const a = finiteLevel(ask);
  const m = finiteLevel(mid);
  if (b == null || a == null || m == null || m <= 0) return null;
  return (a - b) / m * 100;
}

function pickBestStrikeInOtmBand({
  entries, price, minOtmPct, maxOtmPct, side, mids, bids, asks,
}) {
  const px = finiteLevel(price);
  if (px == null || px <= 0 || !entries.length) return null;
  const minP = Number(minOtmPct);
  const maxP = Number(maxOtmPct);
  if (!Number.isFinite(minP) || !Number.isFinite(maxP)) return null;
  let floor;
  let ceil;
  if (side === 'put') {
    floor = px * (1 - maxP);
    ceil = px * (1 - minP);
  } else {
    floor = px * (1 + minP);
    ceil = px * (1 + maxP);
  }
  let pool = entries.filter((e) => e.k >= floor && e.k <= ceil);
  if (!pool.length) {
    if (side === 'put') {
      pool = entries.filter((e) => e.k <= ceil && e.k >= floor * 0.98).sort((a, b) => b.k - a.k);
    } else {
      pool = entries.filter((e) => e.k >= floor).sort((a, b) => a.k - b.k);
    }
    if (pool.length) pool = [pool[0]];
  }
  if (!pool.length) return null;
  let best = null;
  for (const e of pool) {
    const mid = mids && mids[e.i] != null ? finiteLevel(mids[e.i]) : null;
    const spread = spreadPctOfMid(
      bids && bids[e.i],
      asks && asks[e.i],
      mid,
    );
    const spreadKey = spread != null ? spread : 1e9;
    const premKey = mid != null ? mid : -1;
    if (!best || spreadKey < best.spreadKey - 0.001
        || (Math.abs(spreadKey - best.spreadKey) < 0.001 && premKey > best.premKey)) {
      best = { e, spreadKey, premKey };
    }
  }
  return best ? { idx: best.e.i, strike: best.e.k } : null;
}
export function ccUpDayPass(change) {
  if (change == null || change === '') return null;
  const c = Number(change);
  return Number.isFinite(c) ? c > 0 : null;
}

export function ccStrikeTooClose(strike, price, minOtmPct) {
  const k = finiteLevel(strike);
  const px = finiteLevel(price);
  if (k == null || px == null || px <= 0) return null;
  const band = minOtmPct == null ? CC_MIN_OTM_PCT : Number(minOtmPct);
  if (!Number.isFinite(band)) return null;
  return ((k - px) / px) < band;
}

export function ccLetterCaps({ mrStale, upDayFail, strikeTooClose, thinPremium, wideSpread }) {
  const caps = [];
  if (mrStale) caps.push('B');
  if (upDayFail) caps.push('B');
  if (strikeTooClose) caps.push('B');
  for (const c of incomeTradeLetterCaps({ thinPremium, wideSpread })) caps.push(c);
  return caps;
}

function swingHighPivotsInWindow(highs, lows, window) {
  const n = Math.min(highs && highs.length || 0, lows && lows.length || 0);
  if (!n) return { pivots: [], periodHigh: null };
  const start = Math.max(0, n - window);
  const h = [];
  const l = [];
  for (let i = start; i < n; i++) {
    const hv = Number(highs[i]);
    const lv = Number(lows[i]);
    if (Number.isFinite(hv) && Number.isFinite(lv)) {
      h.push(hv);
      l.push(lv);
    }
  }
  if (!h.length) return { pivots: [], periodHigh: null };
  const wing = 2;
  const pivots = [];
  for (let i = wing; i < h.length - wing; i++) {
    let isHigh = true;
    for (let k = 1; k <= wing; k++) {
      if (!(h[i] > h[i - k] && h[i] > h[i + k])) { isHigh = false; break; }
    }
    if (isHigh) pivots.push(h[i]);
  }
  let periodHigh = -Infinity;
  for (let i = 0; i < h.length; i++) if (h[i] > periodHigh) periodHigh = h[i];
  return { pivots, periodHigh: Number.isFinite(periodHigh) ? periodHigh : null };
}

// Fixed CC resistance: 200 SMA and swing / period highs above spot — not a level that tracks price.
export function ccFixedResistance(highs, lows, sma200, price) {
  const px = Number(price);
  if (!Number.isFinite(px)) return { resistance: null, resistanceKind: null };
  const candidates = [];
  const add = (level, kind) => {
    const v = finiteLevel(level);
    if (v != null && v > px) candidates.push({ level: v, kind });
  };
  add(sma200, '200 SMA');
  const w20 = swingHighPivotsInWindow(highs, lows, 20);
  const w60 = swingHighPivotsInWindow(highs, lows, 60);
  for (const v of w20.pivots) add(v, '20d swing high');
  for (const v of w60.pivots) add(v, '60d swing high');
  add(w20.periodHigh, '20-day high');
  add(w60.periodHigh, '60-day high');
  if (!candidates.length) return { resistance: null, resistanceKind: null };
  candidates.sort((a, b) => a.level - b.level);
  return { resistance: candidates[0].level, resistanceKind: candidates[0].kind };
}

export function ccNearResistance(strike, resistance) {
  const k = finiteLevel(strike), r = finiteLevel(resistance);
  if (k == null || r == null || r <= 0) return null;
  return k >= r * (1 - CC_RESIST_BAND);
}

// Nearest OTM call to nearby resistance, else best credit in the 5–8% OTM band.
export function pickCoveredCallStrike(strikes, resistance, price, chainOpts) {
  const list = [];
  const arr = strikes || [];
  for (let i = 0; i < arr.length; i++) {
    const k = Number(arr[i]);
    if (Number.isFinite(k)) list.push({ k, i });
  }
  const empty = { idx: -1, strike: null, mode: 'none', note: '', resistanceFar: false };
  if (!list.length) return empty;
  const px = Number(price);
  const otmOnly = (x) => !Number.isFinite(px) || x.k > px;
  const otm = list.filter(otmOnly);
  if (Number.isFinite(px) && !otm.length) return empty;
  const pool = otm.length ? otm : list.slice();
  let target = finiteLevel(resistance);
  if (target != null && Number.isFinite(px) && target <= px) target = null;
  const opts = chainOpts || {};
  const resistNear = target != null && levelNearAbove(px, target) === true;
  if (target != null && resistNear) {
    pool.sort((a, b) => Math.abs(a.k - target) - Math.abs(b.k - target) || a.k - b.k);
    return {
      idx: pool[0].i,
      strike: pool[0].k,
      mode: 'resistance',
      note: '',
      resistanceFar: false,
    };
  }
  const bandPick = pickBestStrikeInOtmBand({
    entries: pool,
    price: px,
    minOtmPct: CC_OTM_FALLBACK_MIN_PCT,
    maxOtmPct: CC_OTM_FALLBACK_MAX_PCT,
    side: 'call',
    mids: opts.mids,
    bids: opts.bids,
    asks: opts.asks,
  });
  if (bandPick) {
    const far = target != null && levelNearAbove(px, target) === false;
    return {
      ...bandPick,
      mode: 'otm_fallback',
      note: 'No nearby resistance — using a standard OTM strike',
      resistanceFar: far,
    };
  }
  pool.sort((a, b) => {
    const da = Number.isFinite(px) ? Math.abs(a.k - px) : a.k;
    const db = Number.isFinite(px) ? Math.abs(b.k - px) : b.k;
    return da - db || a.k - b.k;
  });
  return {
    idx: pool[0].i,
    strike: pool[0].k,
    mode: 'otm_fallback',
    note: 'No nearby resistance — using a standard OTM strike',
    resistanceFar: target != null,
  };
}

/** CSP put strike when support is not nearby — same OTM band picker as covered calls. */
export function pickCashSecuredPutStrikeNearSupport(strikes, support, price, chainOpts) {
  const list = [];
  const arr = strikes || [];
  for (let i = 0; i < arr.length; i++) {
    const k = Number(arr[i]);
    if (Number.isFinite(k)) list.push({ k, i });
  }
  const empty = { idx: -1, strike: null, mode: 'none', note: '', supportFar: false };
  if (!list.length) return empty;
  const px = Number(price);
  const otm = list.filter((x) => !Number.isFinite(px) || x.k < px);
  if (Number.isFinite(px) && !otm.length) return empty;
  const pool = otm.length ? otm : list.slice();
  const target = finiteLevel(support);
  const supNear = target != null && levelNearBelow(px, target) === true;
  const opts = chainOpts || {};
  if (target != null && supNear) {
    pool.sort((a, b) => Math.abs(a.k - target) - Math.abs(b.k - target) || b.k - a.k);
    return { idx: pool[0].i, strike: pool[0].k, mode: 'support', note: '', supportFar: false };
  }
  const bandPick = pickBestStrikeInOtmBand({
    entries: pool,
    price: px,
    minOtmPct: CSP_OTM_FALLBACK_MIN_PCT,
    maxOtmPct: CSP_OTM_FALLBACK_MAX_PCT,
    side: 'put',
    mids: opts.mids,
    bids: opts.bids,
    asks: opts.asks,
  });
  if (bandPick) {
    return {
      ...bandPick,
      mode: 'otm_fallback',
      note: 'No nearby support — using a standard OTM strike',
      supportFar: target != null && levelNearBelow(px, target) === false,
    };
  }
  return empty;
}

/** Smallest listed call strike >= floor (sorted ascending). */
export function nearestListedCallStrikeAtOrAbove(strikes, minStrike) {
  const floor = finiteLevel(minStrike);
  if (floor == null) return null;
  const sorted = (strikes || [])
    .map((s) => Number(s))
    .filter(Number.isFinite)
    .sort((a, b) => a - b);
  for (const k of sorted) {
    if (k >= floor) return k;
  }
  return null;
}

/**
 * When a covered-call strike is under min OTM, pick a safer alternative without
 * repeating the current strike or another strike that is still under min OTM.
 */
export function ccStrikeTooCloseSuggestion({
  strike,
  price,
  resistance,
  strikes,
  minOtmPct,
}) {
  const band = minOtmPct == null ? CC_MIN_OTM_PCT : Number(minOtmPct);
  const px = finiteLevel(price);
  const cur = finiteLevel(strike);
  const res = finiteLevel(resistance);
  if (px == null || px <= 0 || cur == null || !Number.isFinite(band)) {
    return {
      mode: 'fallback',
      suggestedStrike: null,
      minOtmFloor: null,
      resistanceUnder2Otm: false,
    };
  }
  const minOtmFloor = px * (1 + band);
  const minOtmStrike = nearestListedCallStrikeAtOrAbove(strikes, minOtmFloor);
  const resistPick = pickCoveredCallStrike(strikes, resistance, price);
  const resistStrike = resistPick.strike;
  const resistAtLeast2Otm = resistStrike != null && (resistStrike - px) / px >= band;
  const atResistance = resistStrike != null && resistStrike === cur;
  const resistanceUnder2Otm = res != null && res < minOtmFloor;

  if (!atResistance && resistAtLeast2Otm && resistStrike !== cur) {
    return {
      mode: 'resistance',
      suggestedStrike: resistStrike,
      minOtmFloor,
      resistanceUnder2Otm,
    };
  }

  if ((resistanceUnder2Otm || atResistance) && minOtmStrike != null && minOtmStrike !== cur) {
    return {
      mode: 'min_otm_resistance_low',
      suggestedStrike: minOtmStrike,
      minOtmFloor,
      resistanceUnder2Otm: true,
    };
  }

  if (minOtmStrike != null && minOtmStrike !== cur) {
    return {
      mode: 'min_otm',
      suggestedStrike: minOtmStrike,
      minOtmFloor,
      resistanceUnder2Otm,
    };
  }

  return {
    mode: 'fallback',
    suggestedStrike: null,
    minOtmFloor,
    resistanceUnder2Otm: resistanceUnder2Otm || atResistance,
  };
}

const BROKER_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function expiryBrokerLabel(isoDate) {
  const disp = expiryDisplayBroker(isoDate);
  if (!disp) return '';
  const dt = new Date(`${disp}T12:00:00`);
  return `${BROKER_MONTHS[dt.getMonth()]} ${dt.getDate()} ${dt.getFullYear()}`;
}

function ticketMoney(n) {
  const v = finiteLevel(n);
  if (v == null) return '—';
  return '$' + (Math.round(v * 100) / 100).toFixed(2);
}

function ticketStrikeMoney(n) {
  const v = finiteLevel(n);
  if (v == null) return '—';
  const r = Math.round(v * 100) / 100;
  return '$' + (Number.isInteger(r) ? String(r) : r.toFixed(2));
}

export function chainMidAtStrike(strikes, mids, strike) {
  const k = finiteLevel(strike);
  if (k == null || !strikes || !mids) return null;
  for (let i = 0; i < strikes.length; i++) {
    if (Number(strikes[i]) === k) return finiteLevel(mids[i]);
  }
  return null;
}

export function resolveCcTicketStrike({ scoredStrike, spot, resistance, strikes }) {
  const scored = finiteLevel(scoredStrike);
  const px = finiteLevel(spot);
  if (scored == null || px == null) return { strike: scored, substituted: false, note: '' };
  if (ccStrikeTooClose(scored, px) !== true) {
    return { strike: scored, substituted: false, note: '' };
  }
  const sugg = ccStrikeTooCloseSuggestion({ strike: scored, price: px, resistance, strikes });
  if (sugg.suggestedStrike != null && sugg.suggestedStrike !== scored) {
    let note = `The scorecard strike ${ticketStrikeMoney(scored)} sits at/near resistance but is under ${CC_MIN_OTM_PCT * 100}% above the stock — this ticket uses ${ticketStrikeMoney(sugg.suggestedStrike)} (at least 2% out of the money).`;
    if (sugg.mode === 'min_otm_resistance_low') {
      note = `Resistance is under 2% above the current price — this ticket uses ${ticketStrikeMoney(sugg.suggestedStrike)} (nearest listed strike at least 2% out of the money), not ${ticketStrikeMoney(scored)}.`;
    }
    return { strike: sugg.suggestedStrike, substituted: true, note };
  }
  return {
    strike: scored,
    substituted: false,
    note: `No listed strike is at least ${CC_MIN_OTM_PCT * 100}% out of the money — do not sell ${ticketStrikeMoney(scored)} until a higher strike is available.`,
  };
}

export function yourTradeVerdict({ grade, action, structPct, incomeBlocked }) {
  const pct = Number(structPct) || 0;
  if (incomeBlocked) {
    return { key: 'WAIT', line: "WAIT: don't place it yet" };
  }
  if (grade === 'A' && action === 'ENTRY READY') {
    return { key: 'READY', line: 'READY: place this trade' };
  }
  if (pct < 0.40) {
    return { key: 'SKIP', line: "SKIP: this setup doesn't qualify" };
  }
  return { key: 'WAIT', line: "WAIT: don't place it yet" };
}

/** Short headline + muted subtext for the Big Numbers YOUR TRADE header row. */
export function yourTradeHeadline(opts) {
  const verdictKey = opts.verdictKey;
  if (verdictKey === 'READY') {
    return { headline: 'place the trade', sub: '' };
  }
  if (verdictKey === 'SKIP') {
    return { headline: "setup doesn't qualify", sub: 'structure below 40% pass rate' };
  }
  const strategy = opts.strategy;
  const subParts = [];
  let headline = 'hold for gates';

  if (strategy === 'cc' && opts.upDayFail) {
    headline = 'need an up day';
    subParts.push("price above yesterday's close");
  } else if (!opts.hasMr) {
    headline = 'need MR reading';
  } else if (opts.mrStale) {
    headline = 'need fresh MR';
    if (opts.mrPendingNote) {
      subParts.push(String(opts.mrPendingNote).replace(/^MR pending — /, ''));
    }
  } else if (opts.mrPass === false && opts.mr != null) {
    if (strategy === 'cc') headline = 'need MR +2';
    else if (strategy === 'put' && opts.acq) headline = 'need MR −1';
    else headline = MR_BUY_A_HEADLINE_NEED;
    const now = strategy === 'cc' && opts.mr > 0 ? `+${opts.mr.toFixed(2)}` : opts.mr.toFixed(2);
    subParts.push(`MR now ${now}`);
  }

  if (opts.grade && opts.grade !== 'A' && (Number(opts.structPct) || 0) >= 0.70) {
    subParts.push(`Grade ${opts.grade}, needs A`);
  }
  if (headline === 'hold for gates' && opts.grade && opts.grade !== 'A' && (Number(opts.structPct) || 0) >= 0.70) {
    headline = 'need grade A';
  }

  return { headline, sub: subParts.join(' · ') };
}

export function expiryTileParts(isoDate, dte) {
  const disp = expiryDisplayBroker(isoDate);
  if (!disp) return { main: '—', unit: '', year: '' };
  const dt = new Date(`${disp}T12:00:00`);
  const dteNum = Number(dte);
  const dteBit = Number.isFinite(dteNum) ? ` · ${dteNum} DTE` : '';
  return {
    main: `${BROKER_MONTHS[dt.getMonth()]} ${dt.getDate()}`,
    unit: dteBit.trim(),
    year: String(dt.getFullYear()),
  };
}

function ticketMoneyCollect(n) {
  const v = finiteLevel(n);
  if (v == null) return '—';
  return '$' + Math.round(v).toLocaleString('en-US');
}

function ccSubstitutionFootnote(scoredStrike, resolvedStrike, mode) {
  const scored = finiteLevel(scoredStrike);
  const resolved = finiteLevel(resolvedStrike);
  if (scored == null || resolved == null) return '';
  if (mode === 'min_otm_resistance_low') {
    return `Uses ${ticketStrikeMoney(resolved)} (nearest strike ≥ 2% OTM), not ${ticketStrikeMoney(scored)} — resistance is under 2% above the price`;
  }
  return `Uses ${ticketStrikeMoney(resolved)} (≥ 2% OTM), not ${ticketStrikeMoney(scored)}`;
}

function exitBuybackShort(lo, hi) {
  const loV = finiteLevel(lo);
  const hiV = finiteLevel(hi);
  if (loV != null && hiV != null) {
    return `Exit: buy to close at ${ticketMoney(loV)}–${ticketMoney(hiV)} (keep 80–90%)`;
  }
  return 'Exit: buy to close at 80–90% profit';
}

export function yourTradeWaitText(opts) {
  const verdictKey = opts.verdictKey;
  if (verdictKey === 'READY') return '';
  if (verdictKey === 'SKIP') {
    return 'Too many Laura rules are failing (structure below 40% pass rate). Read the scorecard below before risking money on this name.';
  }
  const strategy = opts.strategy;
  const parts = [];
  if (!opts.hasMr) {
    if (strategy === 'cc') {
      parts.push('Add a Mean Reversion reading from TradingView (or type one in manually). You need +2 or higher (deeply overbought) before selling calls.');
    } else if (strategy === 'put' && opts.acq) {
      parts.push('Add a Mean Reversion reading — accumulation mode wants −1 or lower before selling the put.');
    } else {
      parts.push('Add a Mean Reversion reading — you need −2 or lower (deeply oversold) before entering.');
    }
  } else if (opts.mrStale) {
    const tail = opts.mrPendingNote ? ` (${String(opts.mrPendingNote).replace(/^MR pending — /, '')})` : '';
    parts.push(`Wait for a fresh 4H Mean Reversion close${tail}.`);
  } else if (opts.mrPass === false && opts.mr != null) {
    const target = strategy === 'cc'
      ? '+2 (deeply overbought)'
      : (strategy === 'put' && opts.acq ? '−1' : '−2 (deeply oversold)');
    const now = strategy === 'cc' && opts.mr > 0 ? `+${opts.mr.toFixed(2)}` : opts.mr.toFixed(2);
    const verb = strategy === 'cc' ? 'sell this call' : (strategy === 'put' ? 'sell this put' : 'place the multi-leg order below');
    parts.push(`Wait until Mean Reversion reaches ${target} (now ${now}) — then ${verb}.`);
  }
  if (strategy === 'cc') {
    if (opts.upDayFail) parts.push('Wait for an up day (price above yesterday\'s close) — call premiums are usually richer on green days.');
    if (opts.strikeTooClose && opts.substitutionNote) parts.push(opts.substitutionNote);
    else if (opts.strikeTooClose) parts.push('Use a strike at least 2% above the stock price, not the tight resistance strike.');
  }
  if (opts.grade && opts.grade !== 'A' && (Number(opts.structPct) || 0) >= 0.70) {
    parts.push(`Letter grade is ${opts.grade} — you need grade A with timing gates clear for a full green light.`);
  }
  return parts.join(' ');
}

export function buildCcYourTradeText({
  ticker, expiry, dte, scoredStrike, spot, resistance, strikes, mids, bids, asks,
  snap, buybackLo, buybackHi, strikePickNote,
}) {
  const resolved = resolveCcTicketStrike({ scoredStrike, spot, resistance, strikes });
  const ticketIdx = strikes && resolved.strike != null
    ? strikes.findIndex((s) => Number(s) === Number(resolved.strike))
    : -1;
  const premium = chainMidAtStrike(strikes, mids, resolved.strike)
    ?? chainMidAtStrike(strikes, mids, scoredStrike);
  const ticketBid = (ticketIdx >= 0 && bids) ? finiteLevel(bids[ticketIdx]) : null;
  const ticketAsk = (ticketIdx >= 0 && asks) ? finiteLevel(asks[ticketIdx]) : null;
  const thinPrem = incomePremiumThin(premium, spot);
  const wideSpr = incomeSpreadWide(ticketBid, ticketAsk, premium);
  const incomeBlocked = incomeTradeBlocksReady({ thinPremium: thinPrem, wideSpread: wideSpr });
  const expLabel = expiryBrokerLabel(expiry);
  const verdict = yourTradeVerdict({
    grade: snap.grade,
    action: snap.action,
    structPct: snap.structPct,
    incomeBlocked,
  });
  const order = `Sell to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(resolved.strike)} Call (${dte} DTE) — limit ~${ticketMoney(premium)} (mid). You need 100 ${ticker} shares.` +
    (premium != null ? ` You collect ~$${Math.round(premium * 100)}.` : '');
  let wait = yourTradeWaitText({
    verdictKey: verdict.key,
    strategy: 'cc',
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    upDayFail: snap.upDayFail,
    strikeTooClose: snap.strikeTooClose,
    substitutionNote: resolved.note,
    grade: snap.grade,
    structPct: snap.structPct,
  });
  const lo = finiteLevel(buybackLo);
  const hi = finiteLevel(buybackHi);
  const exit = (lo != null && hi != null)
    ? `Then: place a buy-to-close order at ${ticketMoney(lo)}–${ticketMoney(hi)} (keep 80–90% of the premium).`
    : 'Then: buy to close at 80–90% profit when you want your shares free for another trade.';
  const waitOpts = {
    verdictKey: verdict.key,
    strategy: 'cc',
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    upDayFail: snap.upDayFail,
    strikeTooClose: snap.strikeTooClose,
    substitutionNote: resolved.note,
    grade: snap.grade,
    structPct: snap.structPct,
  };
  const { headline, sub: headlineSub } = yourTradeHeadline(waitOpts);
  const expTile = expiryTileParts(expiry, dte);
  let substitutionFootnote = '';
  if (resolved.substituted) {
    const sugg = ccStrikeTooCloseSuggestion({ strike: scoredStrike, price: spot, resistance, strikes });
    substitutionFootnote = ccSubstitutionFootnote(scoredStrike, resolved.strike, sugg.mode);
  }
  const collectAmt = premium != null ? Math.round(premium * 100) : null;
  const whyExtra = [];
  if (strikePickNote) {
    whyExtra.push({ label: 'Strike', text: strikePickNote });
  }
  if (thinPrem === true) {
    whyExtra.push({ label: 'Warning', text: 'Premium too thin — not worth selling' });
  }
  if (wideSpr === true) {
    whyExtra.push({ label: 'Warning', text: 'Spread too wide — fills will be poor' });
  }
  if (incomeBlocked && verdict.key === 'WAIT') {
    let extraWait = '';
    if (thinPrem === true) extraWait = 'Premium is too thin for a worthwhile covered call — wait for richer premium or a tighter market.';
    else if (wideSpr === true) extraWait = 'Bid-ask spread is too wide — work toward the bid or wait for a tighter quote before selling.';
    if (extraWait) {
      wait = wait ? `${wait} ${extraWait}` : extraWait;
    }
  }
  return {
    verdict,
    headline,
    headlineSub,
    wait,
    order,
    exit,
    exitShort: exitBuybackShort(lo, hi),
    substitutionNote: resolved.substituted ? resolved.note : '',
    substitutionFootnote,
    whyExtra: whyExtra.length ? whyExtra : undefined,
    incomeBlocked,
    thinPremium: thinPrem,
    wideSpread: wideSpr,
    tiles: [
      {
        key: 'Sell',
        strike: ticketStrikeMoney(resolved.strike),
        leg: 'Call',
        legCyan: true,
        sub: `1 ${ticker} · 100 shares`,
      },
      {
        key: 'Expiry',
        dateMain: expTile.main,
        dateUnit: expTile.unit,
        sub: expTile.year,
      },
      {
        key: 'Premium',
        amount: ticketMoney(premium),
        sub: 'limit, mid price',
      },
      {
        key: 'Collect',
        amount: collectAmt != null ? ticketMoneyCollect(collectAmt) : '—',
        sub: 'if filled at mid',
        highlight: true,
      },
    ],
  };
}

export function buildCspYourTradeText({
  ticker, expiry, dte, strike, premium, cashSecured, snap, acq, buybackLo, buybackHi, bid, ask,
}) {
  const expLabel = expiryBrokerLabel(expiry);
  const thinPrem = incomePremiumThin(premium, strike);
  const wideSpr = incomeSpreadWide(bid, ask, premium);
  const incomeBlocked = incomeTradeBlocksReady({ thinPremium: thinPrem, wideSpread: wideSpr });
  const verdict = yourTradeVerdict({
    grade: snap.grade,
    action: snap.action,
    structPct: snap.structPct,
    incomeBlocked,
  });
  const order = `Sell to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(strike)} Put (${dte} DTE) — limit ~${ticketMoney(premium)} (mid).` +
    (cashSecured != null ? ` You need ~$${Math.round(cashSecured)} cash set aside (strike × 100).` : '') +
    (premium != null ? ` You collect ~$${Math.round(premium * 100)}.` : '');
  const wait = yourTradeWaitText({
    verdictKey: verdict.key,
    strategy: 'put',
    acq,
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    grade: snap.grade,
    structPct: snap.structPct,
  });
  let exit;
  if (acq) {
    exit = 'If assigned, you buy 100 shares at the strike (minus premium). If not assigned, keep the credit and sell a covered call (the wheel).';
  } else {
    const lo = finiteLevel(buybackLo);
    const hi = finiteLevel(buybackHi);
    exit = (lo != null && hi != null)
      ? `Then: buy to close at ${ticketMoney(lo)}–${ticketMoney(hi)} (keep 80–90% of the premium).`
      : 'Then: buy to close at 80–90% profit, or let it expire if the stock stays above your strike.';
  }
  const waitOpts = {
    verdictKey: verdict.key,
    strategy: 'put',
    acq,
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    grade: snap.grade,
    structPct: snap.structPct,
  };
  const { headline, sub: headlineSub } = yourTradeHeadline(waitOpts);
  const expTile = expiryTileParts(expiry, dte);
  const cashLabel = cashSecured != null
    ? `1 ${ticker} · ${ticketMoneyCollect(cashSecured)} cash secured`
    : `1 ${ticker}`;
  const collectAmt = premium != null ? Math.round(premium * 100) : null;
  return {
    verdict,
    headline,
    headlineSub,
    wait,
    order,
    exit,
    exitShort: acq
      ? 'Exit: wheel — assignment or keep credit'
      : exitBuybackShort(buybackLo, buybackHi),
    substitutionNote: '',
    substitutionFootnote: '',
    tiles: [
      {
        key: 'Sell',
        strike: ticketStrikeMoney(strike),
        leg: 'Put',
        legCyan: true,
        sub: cashLabel,
      },
      {
        key: 'Expiry',
        dateMain: expTile.main,
        dateUnit: expTile.unit,
        sub: expTile.year,
      },
      {
        key: 'Premium',
        amount: ticketMoney(premium),
        sub: 'limit, mid price',
      },
      {
        key: 'Collect',
        amount: collectAmt != null ? ticketMoneyCollect(collectAmt) : '—',
        sub: 'if filled at mid',
        highlight: true,
      },
    ],
  };
}

export function buildSynthYourTradeText({
  ticker, expiry, dte, strike, callMid, putMid, netCost, snap,
}) {
  const expLabel = expiryBrokerLabel(expiry);
  const verdict = yourTradeVerdict({
    grade: snap.grade,
    action: snap.action,
    structPct: snap.structPct,
  });
  const order =
    `Buy to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(strike)} Call (${dte} DTE) — limit ~${ticketMoney(callMid)} (mid). ` +
    `Sell to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(strike)} Put (${dte} DTE) — limit ~${ticketMoney(putMid)} (mid). ` +
    (netCost != null
      ? (netCost >= 0
        ? `Net debit ~${ticketMoney(netCost)} per share (~$${Math.round(netCost * 100)} per contract).`
        : `Net credit ~${ticketMoney(Math.abs(netCost))} per share.`)
      : '');
  const wait = yourTradeWaitText({
    verdictKey: verdict.key,
    strategy: 'bull',
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    grade: snap.grade,
    structPct: snap.structPct,
  });
  const exit = 'Exit: close both legs together (buy back the put, sell the call) when your thesis is done or risk changes — this is a leveraged margin trade.';
  const waitOpts = {
    verdictKey: verdict.key,
    strategy: 'bull',
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    grade: snap.grade,
    structPct: snap.structPct,
  };
  const { headline, sub: headlineSub } = yourTradeHeadline(waitOpts);
  const expTile = expiryTileParts(expiry, dte);
  const netDebit = netCost != null && netCost >= 0 ? netCost : null;
  const netCredit = netCost != null && netCost < 0 ? Math.abs(netCost) : null;
  const contractCost = netDebit != null ? Math.round(netDebit * 100) : null;
  return {
    verdict,
    headline,
    headlineSub,
    wait,
    order,
    exit,
    exitShort: 'Exit: close both legs together',
    substitutionNote: '',
    substitutionFootnote: '',
    tiles: [
      {
        key: 'Legs',
        multiline: [
          { side: 'BUY', strike: ticketStrikeMoney(strike), leg: 'Call' },
          { side: 'SELL', strike: ticketStrikeMoney(strike), leg: 'Put' },
        ],
        sub: `1 ${ticker} · 2 legs`,
      },
      {
        key: 'Expiry',
        dateMain: expTile.main,
        dateUnit: expTile.unit,
        sub: expTile.year,
      },
      {
        key: netCredit != null ? 'Net Credit' : 'Net Debit',
        amount: netCredit != null ? ticketMoney(netCredit) : ticketMoney(netDebit),
        sub: 'per share, mid',
      },
      {
        key: 'Cost',
        amount: contractCost != null ? ticketMoneyCollect(contractCost) : '—',
        sub: 'per contract',
        highlight: netDebit != null,
      },
    ],
  };
}

export function buildMslYourTradeText({
  ticker, expiry, dte, callStrike, callMid, soldPutStrike, soldPutMid, boughtPutStrike, boughtPutMid,
  putSpreadCredit, netDebit, snap,
}) {
  const expLabel = expiryBrokerLabel(expiry);
  const verdict = yourTradeVerdict({
    grade: snap.grade,
    action: snap.action,
    structPct: snap.structPct,
  });
  const order =
    `Buy to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(callStrike)} Call (${dte} DTE) — limit ~${ticketMoney(callMid)} (mid). ` +
    `Sell to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(soldPutStrike)} Put — limit ~${ticketMoney(soldPutMid)} (mid). ` +
    `Buy to open 1 ${ticker} ${expLabel} ${ticketStrikeMoney(boughtPutStrike)} Put — limit ~${ticketMoney(boughtPutMid)} (mid). ` +
    (putSpreadCredit != null ? `Put spread credit ~${ticketMoney(putSpreadCredit)}. ` : '') +
    (netDebit != null ? `Net debit ~${ticketMoney(netDebit)} per share (~$${Math.round(netDebit * 100)} total).` : '');
  const wait = yourTradeWaitText({
    verdictKey: verdict.key,
    strategy: 'bull',
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    grade: snap.grade,
    structPct: snap.structPct,
  });
  const exit = 'Hold the LEAPS thesis; exit all three legs together if the story breaks or you roll down per Laura\'s MSL rules.';
  const waitOpts = {
    verdictKey: verdict.key,
    strategy: 'bull',
    hasMr: snap.hasMr,
    mrStale: snap.mrStale,
    mrPass: snap.mrPass,
    mr: snap.mr,
    mrPendingNote: snap.mrPendingNote,
    grade: snap.grade,
    structPct: snap.structPct,
  };
  const { headline, sub: headlineSub } = yourTradeHeadline(waitOpts);
  const expTile = expiryTileParts(expiry, dte);
  const totalDebit = netDebit != null ? Math.round(netDebit * 100) : null;
  return {
    verdict,
    headline,
    headlineSub,
    wait,
    order,
    exit,
    exitShort: 'Exit: close all 3 legs together',
    substitutionNote: '',
    substitutionFootnote: '',
    tiles: [
      {
        key: 'Legs',
        multiline: [
          { side: 'BUY', strike: ticketStrikeMoney(callStrike), leg: 'Call' },
          { side: 'SELL', strike: ticketStrikeMoney(soldPutStrike), leg: 'Put' },
          { side: 'BUY', strike: ticketStrikeMoney(boughtPutStrike), leg: 'Put' },
        ],
        sub: `1 ${ticker} · 3 legs`,
      },
      {
        key: 'Expiry',
        dateMain: expTile.main,
        dateUnit: expTile.unit,
        sub: expTile.year,
      },
      {
        key: 'Net Debit',
        amount: ticketMoney(netDebit),
        sub: putSpreadCredit != null
          ? `put spread credit ${ticketMoney(putSpreadCredit)} · per share`
          : 'per share, mid',
      },
      {
        key: 'Total',
        amount: totalDebit != null ? ticketMoneyCollect(totalDebit) : '—',
        sub: 'net debit · 1 contract set',
        highlight: totalDebit != null,
      },
    ],
  };
}

export function fmtSignedPct(v, dec = 2) {
  const n = Number(v);
  if (!Number.isFinite(n)) return null;
  const d = dec !== undefined ? dec : 2;
  const body = (Math.round(n * 10 ** d) / 10 ** d).toFixed(d);
  return (n >= 0 ? '+' : '') + body + '%';
}

// Both sides known and true → pass. Either side false → fail. Otherwise unknown.
export function andPass(a, b) {
  if (a === false || b === false) return false;
  if (a === true && b === true) return true;
  return null;
}

// Laura's 3× target: call strike + 3 × net debit. GOOG 240 call, $75 debit → 465.
export function mslTarget3x(callStrike, netDebit) {
  const k = Number(callStrike), d = Number(netDebit);
  if (!Number.isFinite(k) || !Number.isFinite(d)) return null;
  return k + 3 * d;
}

// MSL long-put spread width. Selection may go to 30%; the scored OG rule passes only at ≤20%.
export function mslWidthPass(width, price) {
  const w = Number(width), px = Number(price);
  if (!Number.isFinite(w) || !Number.isFinite(px) || px <= 0) return null;
  return (w / px) <= 0.20;
}

// A failing 3× test caps the letter at B. Credit and risk are ordinary pills.
export function mslLetterCaps({ threeXFail }) {
  return threeXFail === true ? ['B'] : [];
}

// CSP: MR, breakeven vs support or 200 SMA, earnings, 30–45 DTE.
export function cspParts({ mrPass, breakeven, earn, dte }) {
  return [
    flagPoint(mrPass, GRADE_PTS.og, true),
    flagPoint(breakeven, GRADE_PTS.og),
    flagPoint(earn, GRADE_PTS.og),
    flagPoint(dte, GRADE_PTS.og),
  ];
}

// Covered call: MR, strike near resistance, earnings, 30–45 DTE.
export function ccParts({ mrPass, resist, earn, dte }) {
  return [
    flagPoint(mrPass, GRADE_PTS.og, true),
    flagPoint(resist, GRADE_PTS.og),
    flagPoint(earn, GRADE_PTS.og),
    flagPoint(dte, GRADE_PTS.og),
  ];
}

// Synthetic long: MR, furthest LEAPS >365, same-strike ATM, liquidity.
export function synthParts({ mrPass, leaps, sameStrike, liquidity }) {
  return [
    flagPoint(mrPass, GRADE_PTS.og, true),
    flagPoint(leaps, GRADE_PTS.og),
    flagPoint(sameStrike, GRADE_PTS.og),
    flagPoint(liquidity, GRADE_PTS.og),
  ];
}

// MSL: MR, put credit≥42% of width (width ≤20% is a watch note), 50/50 call, risk vs stock
// (≤50% ideal, amber pass to 55%) AND breakeven within 10%, and the 3× test.
export function mslParts({ mrPass, creditWidth, ie, riskBe, threeX }) {
  return [
    flagPoint(mrPass, GRADE_PTS.og, true),
    flagPoint(creditWidth, GRADE_PTS.og),
    flagPoint(ie, GRADE_PTS.og),
    flagPoint(riskBe, GRADE_PTS.og),
    flagPoint(threeX, GRADE_PTS.og),
  ];
}

// Structure is "ready" at the same 70% the dashboard uses for an Ideal badge.
export const MR_STRONG_PCT = 0.70;

// Fold a live MR reading into an already-weighted structure score.
// direction 'bull' passes at MR <= threshold (default -2). direction 'call' passes at MR >= threshold (default +2).
// No reading keeps the structure total, caps the letter at B, and returns CONFIRM MR.
// mrWeight defaults to one OG rule (2).
export function liveMrScore({
  structureScore, structureTotal, mr, direction, threshold, mrWeight, mrRecord, nowMs, entryBlocked,
  price, sma200, support,
}) {
  const passes = Math.max(0, Number(structureScore) || 0);
  const base = Math.max(0, Number(structureTotal) || 0);
  const w = mrWeight == null ? GRADE_PTS.og : mrWeight;
  const n = finiteMr(mr);
  const now = nowMs == null ? Date.now() : nowMs;
  const rec = mrRecord || (n == null ? null : { value: n });
  const stale = n != null && isMrStale(rec, now);
  const mrPass = n == null ? null : (stale ? false : (direction === 'call'
    ? n >= (threshold == null ? 2 : threshold)
    : mrPassesBuyAGradeGate(n, price, sma200, support)));
  const structureStrong = base > 0 && passes / base >= MR_STRONG_PCT;
  const parts = [
    base > 0 ? { earned: passes, weight: base, mr: false } : null,
    n == null ? null : { earned: mrPass ? w : 0, weight: w, mr: true },
  ];
  const graded = gradeFromParts(parts, mrPass, []);
  const blocked = !!(entryBlocked && (entryBlocked.upDayFail || entryBlocked.strikeTooClose));
  const action = mrActionLabel({
    structureStrong,
    mrPass,
    hasMr: n != null,
    mrStale: stale,
    entryBlocked: blocked,
  });
  return {
    score: graded.score,
    total: graded.total,
    grade: graded.grade,
    action,
    mrPass,
    hasMr: n != null,
    structureStrong,
    mrStale: stale,
    mrPendingNote: stale ? formatMrPendingCt(now) : null,
  };
}

function countTrue(flags) {
  let n = 0;
  for (const f of flags) if (f === true) n++;
  return n;
}

// ── Pure helpers shared with the analyzers (keep the frontend copies in sync) ──
// Wide bid-ask (>15% of mid) or thin open interest (<100). Same guard CSP and covered calls use.
export const LIQ_WIDE_SPREAD_PCT = 15;
export const LIQ_THIN_OI = 100;
export const LIQ_THIN_EXPIRY_TOTAL = 500;

export function chainTotalOpenInterest(chain) {
  if (!chain || !Array.isArray(chain.openInterest) || !chain.openInterest.length) return null;
  let sum = 0;
  let any = false;
  for (const v of chain.openInterest) {
    if (v == null || isNaN(Number(v))) continue;
    any = true;
    sum += Number(v);
  }
  return any ? sum : null;
}

export function liquidityBlocksIdealEntry({ strikeOi, expiryTotalOi, wideSpread }) {
  const thinStrike = strikeOi != null && Number(strikeOi) < LIQ_THIN_OI;
  const thinExpiry = expiryTotalOi != null && Number(expiryTotalOi) < LIQ_THIN_EXPIRY_TOTAL;
  return !!(wideSpread || thinStrike || thinExpiry);
}

export function suggestMoreLiquidExpiry({
  currentExpiry, currentTotalOi, expirations, oiByExpiry, minDTE, maxDTE, now,
}) {
  if (!currentExpiry || !oiByExpiry || typeof oiByExpiry !== 'object') return null;
  const cur = Number(currentTotalOi);
  const curOi = Number.isFinite(cur) ? cur : 0;
  const dteOf = (e) => dteFromStr(e, now);
  const inWindow = (e) => {
    const d = dteOf(e);
    return d !== null && d >= minDTE && d <= maxDTE;
  };
  let best = null;
  for (const exp of (expirations || [])) {
    if (exp === currentExpiry || !inWindow(exp)) continue;
    const oi = Number(oiByExpiry[exp]);
    if (!Number.isFinite(oi) || oi <= curOi) continue;
    const qualifies = (curOi < LIQ_THIN_OI && oi >= 500) || (curOi > 0 && oi >= curOi * 5) || (curOi === 0 && oi >= 500);
    if (!qualifies) continue;
    if (!best || oi > best.totalOi) best = { expiry: exp, totalOi: oi };
  }
  return best;
}

export function noteLiquidExpiryOutsideWindow({
  currentTotalOi, expirations, oiByExpiry, minDTE, maxDTE, now,
}) {
  if (!oiByExpiry || typeof oiByExpiry !== 'object') return null;
  const cur = Number(currentTotalOi);
  const curOi = Number.isFinite(cur) ? cur : 0;
  const dteOf = (e) => dteFromStr(e, now);
  let best = null;
  for (const exp of (expirations || [])) {
    const d = dteOf(exp);
    if (d == null || (d >= minDTE && d <= maxDTE)) continue;
    const oi = Number(oiByExpiry[exp]);
    if (!Number.isFinite(oi)) continue;
    if (curOi < LIQ_THIN_OI && oi >= 500) { /* ok */ }
    else if (curOi > 0 && oi < curOi * 5) continue;
    else if (curOi === 0 && oi < 500) continue;
    if (!best || oi > best.totalOi) best = { expiry: exp, totalOi: oi, dte: d };
  }
  return best;
}

export function legLiquidity(bid, ask, mid, oi) {
  const spreadPct = (bid != null && ask != null && mid != null && mid > 0)
    ? ((ask - bid) / mid * 100) : null;
  const oiN = (oi == null || isNaN(Number(oi))) ? null : Number(oi);
  return {
    spreadPct,
    wideSpread: spreadPct != null && spreadPct > LIQ_WIDE_SPREAD_PCT,
    thinOi: oiN != null && oiN < LIQ_THIN_OI,
  };
}

// Grade Mine: use the typed strike when that contract is listed. Otherwise report the nearest
// listed strike. Never substitute without the caller showing `snapped`.
export function resolveTypedStrike(strikes, typed) {
  if (!strikes || !strikes.length || typed == null || isNaN(typed)) {
    return { idx: -1, strike: null, snapped: false, typed: typed };
  }
  for (let i = 0; i < strikes.length; i++) {
    if (strikes[i] != null && Math.abs(strikes[i] - typed) <= 0.001) {
      return { idx: i, strike: strikes[i], snapped: false, typed: typed };
    }
  }
  let idx = -1, best = Infinity;
  for (let i = 0; i < strikes.length; i++) {
    if (strikes[i] == null) continue;
    const d = Math.abs(strikes[i] - typed);
    if (d < best) { best = d; idx = i; }
  }
  if (idx < 0) return { idx: -1, strike: null, snapped: false, typed: typed };
  return { idx, strike: strikes[idx], snapped: Math.abs(strikes[idx] - typed) > 0.001, typed: typed };
}

// Course 301 same-strike ATM synthetic long: the strike nearest spot that exists on BOTH
// the call and the put chain. Breakeven = that strike + net debit (call mid − put mid).
// This is the SL the "within 10%" check compares against — not a synthetic built on the
// MSL's deep-ITM call.
export function sameStrikeAtmSynthetic(price, callChain, putChain) {
  if (price == null || !callChain || !callChain.strike || !putChain || !putChain.strike) return null;
  const putMap = {};
  for (let i = 0; i < putChain.strike.length; i++) {
    if (putChain.strike[i] != null) putMap[putChain.strike[i]] = i;
  }
  let best = Infinity, bc = -1, bp = -1, strike = null;
  for (let i = 0; i < callChain.strike.length; i++) {
    const s = callChain.strike[i];
    if (s == null || !(s in putMap)) continue;
    const d = Math.abs(s - price);
    if (d < best) { best = d; bc = i; bp = putMap[s]; strike = s; }
  }
  if (bc < 0) return null;
  const callMid = callChain.mid ? callChain.mid[bc] : null;
  const putMid = putChain.mid ? putChain.mid[bp] : null;
  const netDebit = (callMid != null && putMid != null) ? (callMid - putMid) : null;
  return {
    strike, callIdx: bc, putIdx: bp, callMid, putMid, netDebit,
    breakeven: netDebit == null ? null : strike + netDebit,
  };
}

// |MSL breakeven − ATM-SL breakeven| / ATM-SL breakeven, in percent. null when either side is missing.
export function breakevenGapPct(mslBreakeven, slBreakeven) {
  if (mslBreakeven == null || slBreakeven == null || slBreakeven === 0) return null;
  return Math.abs(mslBreakeven - slBreakeven) / Math.abs(slBreakeven) * 100;
}
export function breakevenWithin10(mslBreakeven, slBreakeven) {
  const pct = breakevenGapPct(mslBreakeven, slBreakeven);
  return pct == null ? null : pct <= 10;
}

// Below the 42% put-credit floor the short put stays ATM (Course 301). Guidance widens the
// long put inside 20–30% of price, or waits. It does not push the short put further OTM.
export function mslPutCreditGuidance(putCreditPct) {
  if (putCreditPct == null || isNaN(putCreditPct) || putCreditPct >= 42) return null;
  return 'Keep the short put at the ATM strike (Course 301). Widen the long put inside the 20–30% width limit, or wait for better IV / a better setup. Do not move the short put further OTM.';
}

// \u2500\u2500 Server-side LEAPS-chain scoring for MSL + Synthetic Long \u2500\u2500
// Ports the frontend runMslPhase3 / runSynthPhase3 logic exactly so dashboard
// cards match the analyzers, without the client needing to fetch chains (phase 3).
function scoreMslChains(price, mr, expiry, dte, callChain, putChain, week52H, levelCtx) {
  const rawCall = callChain, rawPut = putChain;
  const ctx = levelCtx || {};
  const out = { chainScored: false, expiry: expiry, mr: mr, pills: 'og',
    c1: mrBuyAGradeCriterion(mr, price, ctx.sma200, ctx.support), c2: null, c3: null, c4: null, c5: null, c6: null, c7: null, c8: null, c9: null,
    c10: null, c11: null,
    weighted: null, t1Pass: null, score: null, callRatio: null, netDebitPct: null, putCreditPct: null, riskRatio: null,
    threeXFail: null, threeXPass: null, target3x: null, move3xPct: null };
  // LEAPS longer than a year is a silent filter. Shorter chains are not scored.
  if (!(Number(dte) > 365)) return out;
  if (!callChain || !callChain.strike || !putChain || !putChain.strike || !callChain.strike.length || !putChain.strike.length) return out;
  callChain = mslFilterRoundStrikes(callChain, price);
  putChain = mslFilterRoundStrikes(putChain, price);
  // Bull put spread — short at or one strike below spot; width ≤20%; credit ≥42% (shared picker).
  const _ps = pickMslPutSpread(putChain, price);
  const soldPutIdx = _ps.soldPutIdx;
  const boughtPutIdx = _ps.boughtPutIdx;
  if (soldPutIdx < 0 || boughtPutIdx < 0) return out;
  const soldPutStrike = putChain.strike[soldPutIdx];
  const soldPutMid = putChain.mid ? putChain.mid[soldPutIdx] : null;
  const boughtPutStrike = putChain.strike[boughtPutIdx];
  const boughtPutMid = putChain.mid ? putChain.mid[boughtPutIdx] : null;
  const spreadWidth = soldPutStrike - boughtPutStrike;
  const putSpreadCredit = (soldPutMid !== null && boughtPutMid !== null) ? soldPutMid - boughtPutMid : null;
  const putCreditPct = (putSpreadCredit !== null && spreadWidth > 0) ? (putSpreadCredit / spreadWidth * 100) : null;
  const bestCallIdx = pickDeepItmCall5050(callChain, price);
  if (bestCallIdx < 0) return out;
  const callStrike = callChain.strike[bestCallIdx];
  const callMid = callChain.mid[bestCallIdx];
  const callRatio = (price - callStrike) / callMid;
  const callOI = callChain.openInterest ? callChain.openInterest[bestCallIdx] : null;
  const soldPutOI = putChain.openInterest ? putChain.openInterest[soldPutIdx] : null;
  const boughtPutOI = putChain.openInterest ? putChain.openInterest[boughtPutIdx] : null;
  const netDebit = (callMid !== null && putSpreadCredit !== null) ? callMid - putSpreadCredit : null;
  const netDebitPct = (netDebit !== null && price) ? (netDebit / price * 100) : null;
  const mslRisk = (netDebit !== null && spreadWidth > 0) ? (netDebit + spreadWidth) : null;
  const creditOk = putCreditPct !== null ? putCreditPct >= 42 : null;
  const spreadWidthPct = (spreadWidth > 0 && price) ? (spreadWidth / price * 100) : null;
  out.spreadWidthPct = spreadWidthPct;
  out.c10 = mslWidthPass(spreadWidth, price); // watch/extra: Laura width guideline (not scored in c2)
  out.c2 = creditOk; // scored: put credit ≥42% of width only
  const callIeEval = evaluateCallIntrinsicExtrinsic(callRatio);
  out.c3 = callIeEval.pass;
  out.c3Amber = callIeEval.amber;
  out.c5 = null; // net-debit cap is not a Laura rule
  out.c6 = callOI !== null ? callOI >= 500 : null;
  out.c7 = soldPutOI !== null ? soldPutOI >= 500 : null;
  out.c9 = null; // credit ≥6% of price is not a Laura rule
  const mslBe = (callStrike != null && netDebit != null) ? (callStrike + netDebit) : null;
  const atmSl = sameStrikeAtmSynthetic(price, rawCall, rawPut);
  const slBe = atmSl ? atmSl.breakeven : null;
  const slRisk = (atmSl && atmSl.netDebit != null) ? (atmSl.strike + atmSl.netDebit) : null;
  const riskRatio = (slRisk && slRisk > 0 && mslRisk !== null) ? (mslRisk / slRisk * 100) : null;
  const riskVsStockPct = riskVsStockPctFromRiskPerShare(mslRisk, price);
  const riskStockEval = evaluateRiskVsStockPct(riskVsStockPct);
  out.mslBreakeven = mslBe;
  out.slBreakeven = slBe;
  out.c11 = breakevenWithin10(mslBe, slBe);
  out.riskVsStockPct = riskVsStockPct;
  out.riskVsStockWarn = riskStockEval.amber;
  out.c8 = andPass(riskStockEval.pass, out.c11); // risk vs stock (≤50 ideal, amber to 55%) AND breakeven within 10%
  out.callRatio = callRatio; out.netDebitPct = netDebitPct; out.putCreditPct = putCreditPct; out.riskRatio = riskRatio;
  out.mslRisk = mslRisk; out.slRisk = slRisk;
  // 3× target = call strike + 3 × net debit. GOOG 240 call at a $75 debit → 465.
  // Above the 52-week high fails the pill and caps the letter at B.
  const target3x = mslTarget3x(callStrike, netDebit);
  out.target3x = target3x;
  out.move3xPct = (target3x !== null && price) ? ((target3x / price - 1) * 100) : null;
  out.threeXFail = (target3x !== null && week52H) ? (target3x > week52H) : null;
  out.threeXPass = out.threeXFail === true ? false : (out.threeXFail === false ? true : null);
  const mslGraded = gradeFromParts(
    mslParts({
      mrPass: out.c1, creditWidth: out.c2, ie: out.c3, riskBe: out.c8, threeX: out.threeXPass,
    }),
    out.c1,
    mslLetterCaps({ threeXFail: out.threeXFail })
  );
  out.score = mslGraded.score;
  out.total = mslGraded.total;
  out.grade = mslGraded.grade;
  out.weighted = mslGraded.score;
  const oiHardReject = (callOI !== null && callOI < 10) || (soldPutOI !== null && soldPutOI < 25);
  // Thesis gates are credit + risk + tradeable legs. MR caps the letter at B; it does not cap at D.
  out.t1Pass = (out.c2 === true && out.c8 === true && !oiHardReject);
  out.chainScored = true;
  out.legOiSum = (Number(callOI) || 0) + (Number(soldPutOI) || 0) + (Number(boughtPutOI) || 0);
  out.tradeLegOi = { call: callOI, soldPut: soldPutOI, boughtPut: boughtPutOI };
  return out;
}
export { scoreMslChains };

// Cache key for public market data. Vendor tokens never become part of the key.
export function upstreamCacheKey(rawUrl) {
  const u = new URL(rawUrl);
  const drop = [];
  for (const k of u.searchParams.keys()) {
    if (k.toLowerCase() === 'token' || k.toLowerCase() === 'apikey') drop.push(k);
  }
  for (const k of drop) u.searchParams.delete(k);
  u.hash = '';
  return u.toString();
}

// Cloudflare's caches.default is shared across isolates. Never store authenticated
// app routes (/api/mr, /api/auth, /api/stripe, checkout) — only vendor market data.
export function isSharedCacheable(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { return false; }
  const path = u.pathname.toLowerCase();
  if (path.startsWith('/api/mr') || path.startsWith('/api/auth') || path.startsWith('/api/stripe')
      || path.startsWith('/auth/') || path.startsWith('/stripe/')) return false;
  return u.hostname === MD_HOST || u.hostname === TD_HOST;
}

function cloudflareCache() {
  try {
    if (typeof caches === 'undefined' || !caches || !caches.default) return null;
    return caches.default;
  } catch { return null; }
}

async function sharedCacheMatch(rawUrl) {
  if (!isSharedCacheable(rawUrl)) return null;
  const cache = cloudflareCache();
  if (!cache) return null;
  try {
    return await cache.match(new Request(upstreamCacheKey(rawUrl), { method: 'GET' }));
  } catch { return null; }
}

async function sharedCachePut(rawUrl, text, status, contentType, ttlMs) {
  if (!isSharedCacheable(rawUrl)) return;
  if (status !== 200 && status !== 203) return;
  const cache = cloudflareCache();
  if (!cache) return;
  try {
    const seconds = Math.max(1, Math.ceil((ttlMs || CACHE_TTL_STOCK) / 1000));
    const res = new Response(text, {
      status,
      headers: {
        'Content-Type': contentType || 'application/json',
        'Cache-Control': 'public, max-age=' + seconds,
      },
    });
    await cache.put(new Request(upstreamCacheKey(rawUrl), { method: 'GET' }), res);
  } catch { /* Node unit tests have no Cache API */ }
}

export function isOptionChainUrl(rawUrl) {
  try { return /\/v1\/options\/chain\//.test(new URL(rawUrl).pathname); }
  catch { return false; }
}

export function toCachedModeUrl(rawUrl) {
  const u = new URL(rawUrl);
  u.searchParams.set('mode', 'cached');
  return u.toString();
}

export function toLiveModeUrl(rawUrl) {
  const u = new URL(rawUrl);
  u.searchParams.delete('mode');
  return u.toString();
}

// A cached miss falls through to a live chain. Cap strikes on that live call only,
// so an uncached LEAPS chain cannot bill hundreds of credits. Side-filtered chains
// keep 40 strikes; a combined chain (no side) keeps 30. An existing strikeLimit wins.
export function liveFallbackUrl(rawUrl) {
  const u = new URL(toLiveModeUrl(rawUrl));
  if (!u.searchParams.has('strikeLimit')) {
    const side = (u.searchParams.get('side') || '').trim();
    u.searchParams.set('strikeLimit', side ? '40' : '30');
  }
  return u.toString();
}

// mode=cached is 1 credit for the whole chain. 200 and 203 are hits — no strikeLimit.
// 204 (nothing cached) and 402/403 (plan can't use cached mode) retry once live, capped.
export async function resolveChainFetch(url, get) {
  if (!isOptionChainUrl(url)) {
    const one = await get(url);
    return Object.assign({}, one, { chainMode: null, url });
  }
  let explicit = null;
  try { explicit = new URL(url).searchParams.get('mode'); } catch { explicit = null; }
  if (explicit === 'live') {
    const liveUrl = toLiveModeUrl(url);
    const one = await get(liveUrl);
    return Object.assign({}, one, { chainMode: 'live', url: liveUrl });
  }
  const cachedUrl = explicit === 'cached' ? url : toCachedModeUrl(url);
  const first = await get(cachedUrl);
  if (first.status === 200 || first.status === 203) {
    return Object.assign({}, first, { chainMode: 'cached', url: cachedUrl });
  }
  if (first.status === 204 || first.status === 402 || first.status === 403) {
    const liveUrl = liveFallbackUrl(url);
    const second = await get(liveUrl);
    return Object.assign({}, second, { chainMode: 'live', url: liveUrl });
  }
  return Object.assign({}, first, { chainMode: 'cached', url: cachedUrl });
}

export function marketDataResponseCacheable(url, status, text) {
  if (status !== 200 && status !== 203) return false;
  if (!isOptionChainUrl(url)) return true;
  try {
    const j = JSON.parse(text || '{}');
    if (!j || j.s === 'no_data') return false;
    if (Array.isArray(j.strike) && j.strike.length === 0) return false;
  } catch {
    return false;
  }
  return true;
}

async function readOne(url) {
  const key = upstreamCacheKey(url);
  const mem = getCached(key);
  if (mem) return { status: mem.status, text: mem.data, contentType: mem.contentType, cacheHeader: 'HIT', url };
  const shared = await sharedCacheMatch(url);
  if (shared) {
    const text = await shared.text();
    const status = shared.status || 200;
    const contentType = shared.headers.get('Content-Type') || 'application/json';
    putCache(key, text, contentType, status, ttlForUrl(url));
    return { status, text, contentType, cacheHeader: 'SHARED', url };
  }
  const headers = { 'User-Agent': 'OptionsEdgePro/1.0' };
  // Do not follow redirects. A 3xx to another host would send the vendor key along.
  let res = await fetch(url, { headers, redirect: 'manual' });
  let attempt = 0;
  const backoffMs = [600, 1500, 3500];
  while (res.status === 429 && attempt < backoffMs.length) {
    const wait = backoffMs[attempt];
    attempt++;
    try { await res.text(); } catch { /* discard the rate-limit body before retrying */ }
    await new Promise((r) => setTimeout(r, wait));
    res = await fetch(url, { headers, redirect: 'manual' });
  }
  const text = await res.text();
  const contentType = res.headers.get('Content-Type') || 'application/json';
  if (marketDataResponseCacheable(url, res.status, text)) {
    putCache(key, text, contentType, res.status, ttlForUrl(url));
    await sharedCachePut(url, text, res.status, contentType, ttlForUrl(url));
  }
  return { status: res.status, text, contentType, cacheHeader: 'MISS', url };
}

async function readThroughCache(url) {
  return resolveChainFetch(url, readOne);
}

export async function sharedCachedFetch(url, hooks) {
  const got = await readThroughCache(url);
  if (hooks && typeof hooks.onChainMode === 'function' && got.chainMode) hooks.onChainMode(got.chainMode);
  if (got.status !== 200 && got.status !== 203) {
    const err = new Error('HTTP ' + got.status);
    err.status = got.status;
    throw err;
  }
  if (!got.text) return null;
  return JSON.parse(got.text);
}

// Module-level cached fetch so handleIvSeed / backfillIvHistory can use it too.
// scoreTicker shadows this with a wrapper that records chainMode.
async function cachedFetch(url) {
  return sharedCachedFetch(url);
}

function ymdUTC(d) {
  return d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0') + '-' + String(d.getUTCDate()).padStart(2, '0');
}

function firstOf(v) { return Array.isArray(v) ? v[0] : v; }
function numOf(v) {
  const n = parseFloat(firstOf(v));
  return Number.isFinite(n) ? n : NaN;
}

// MarketData quote payloads are length-1 arrays. changepct is a decimal (0.0124 → 1.24).
export function mapMarketDataQuote(md) {
  if (!md || typeof md !== 'object') return null;
  if (md.s && md.s !== 'ok') return null;
  let price = numOf(md.last);
  if (!Number.isFinite(price)) price = numOf(md.mid);
  if (!Number.isFinite(price)) {
    const bid = numOf(md.bid), ask = numOf(md.ask);
    if (Number.isFinite(bid) && Number.isFinite(ask)) price = (bid + ask) / 2;
  }
  if (!Number.isFinite(price)) return null;
  const changepct = numOf(md.changepct);
  const changePct = Number.isFinite(changepct) ? changepct * 100 : NaN;
  const week52H = numOf(md['52weekHigh'] != null ? md['52weekHigh'] : md.fiftyTwoWeekHigh);
  const week52L = numOf(md['52weekLow'] != null ? md['52weekLow'] : md.fiftyTwoWeekLow);
  return {
    price, close: price,
    change: numOf(md.change),
    changePct, percent_change: changePct,
    week52H, week52L,
    fifty_two_week: { high: week52H, low: week52L },
    volume: firstOf(md.volume),
  };
}

export function quoteFromTwelveData(q) {
  if (!q || typeof q !== 'object') return null;
  if (q.status === 'error') return null;
  const price = parseFloat(q.close != null ? q.close : q.price);
  if (!Number.isFinite(price)) return null;
  const hi = q.fifty_two_week && q.fifty_two_week.high != null ? q.fifty_two_week.high : q.high;
  const lo = q.fifty_two_week && q.fifty_two_week.low != null ? q.fifty_two_week.low : q.low;
  const changePct = parseFloat(q.percent_change);
  const week52H = parseFloat(hi);
  const week52L = parseFloat(lo);
  return {
    price, close: price,
    change: parseFloat(q.change),
    changePct, percent_change: changePct,
    week52H, week52L,
    fifty_two_week: { high: week52H, low: week52L },
  };
}

export async function loadQuote(ticker, env, opts = {}) {
  const getJson = opts.getJson;
  const symbol = String(ticker || '').toUpperCase();
  if (env && env.MD_TOKEN) {
    try {
      const raw = await getJson('https://api.marketdata.app/v1/stocks/quotes/' + symbol + '/?52week=true&token=' + env.MD_TOKEN);
      const mapped = mapMarketDataQuote(raw);
      if (mapped) return Object.assign({ source: 'marketdata' }, mapped);
    } catch { /* fall through to TwelveData when it is configured */ }
  }
  if (env && env.TD_KEY) {
    const raw = await getJson('https://api.twelvedata.com/quote?symbol=' + symbol + '&country=United%20States&apikey=' + env.TD_KEY);
    const mapped = quoteFromTwelveData(raw);
    if (mapped) return Object.assign({ source: 'twelvedata' }, mapped);
  }
  throw new Error('Quote unavailable');
}

// Wilder ATR. First value is the SMA of the first `period` true ranges, then
// ATR_i = (ATR_{i-1} * (period-1) + TR_i) / period. Series is oldest-first.
export function wilderAtrSeries(highs, lows, closes, period = 14) {
  const n = Math.min(highs.length, lows.length, closes.length);
  if (!n || n < period) return [];
  const tr = new Array(n);
  for (let i = 0; i < n; i++) {
    const hl = highs[i] - lows[i];
    if (i === 0) { tr[i] = hl; continue; }
    tr[i] = Math.max(hl, Math.abs(highs[i] - closes[i - 1]), Math.abs(lows[i] - closes[i - 1]));
  }
  let atr = 0;
  for (let i = 0; i < period; i++) atr += tr[i];
  atr /= period;
  const series = [atr];
  for (let i = period; i < n; i++) {
    atr = (atr * (period - 1) + tr[i]) / period;
    series.push(atr);
  }
  return series;
}

// Support and resistance from the last 60 daily bars. A swing is a 2-bar pivot
// (strictly beyond both neighbors). Without a spot price, the most recent pivot wins,
// else the 60-day extreme. With spot price, support is below price and resistance above.
export function swingLevels(highs, lows, window = 60, opts) {
  const n = Math.min(highs && highs.length || 0, lows && lows.length || 0);
  const empty = { support: null, resistance: null, supportKind: null, resistanceKind: null };
  if (!n) return empty;
  const price = opts && opts.price != null ? Number(opts.price) : null;
  const week52H = opts && opts.week52H != null ? Number(opts.week52H) : null;
  const week52L = opts && opts.week52L != null ? Number(opts.week52L) : null;
  const start = Math.max(0, n - window);
  const h = [], l = [];
  for (let i = start; i < n; i++) {
    const hv = Number(highs[i]), lv = Number(lows[i]);
    if (!Number.isFinite(hv) || !Number.isFinite(lv)) continue;
    h.push(hv);
    l.push(lv);
  }
  if (!h.length) return empty;
  const wing = 2;
  const swingLows = [], swingHighs = [];
  for (let i = wing; i < l.length - wing; i++) {
    let isLow = true, isHigh = true;
    for (let k = 1; k <= wing; k++) {
      if (!(l[i] < l[i - k] && l[i] < l[i + k])) isLow = false;
      if (!(h[i] > h[i - k] && h[i] > h[i + k])) isHigh = false;
    }
    if (isLow) swingLows.push(l[i]);
    if (isHigh) swingHighs.push(h[i]);
  }
  let dayLow = Infinity, dayHigh = -Infinity;
  for (let i = 0; i < l.length; i++) {
    if (l[i] < dayLow) dayLow = l[i];
    if (h[i] > dayHigh) dayHigh = h[i];
  }
  if (!Number.isFinite(price)) {
    const swingLow = swingLows.length ? swingLows[swingLows.length - 1] : null;
    const swingHigh = swingHighs.length ? swingHighs[swingHighs.length - 1] : null;
    return {
      support: swingLow != null ? swingLow : dayLow,
      resistance: swingHigh != null ? swingHigh : dayHigh,
      supportKind: swingLow != null ? 'swing' : '60-day low',
      resistanceKind: swingHigh != null ? 'swing' : '60-day high',
    };
  }
  let support = null, supportKind = null;
  for (let i = swingLows.length - 1; i >= 0; i--) {
    if (swingLows[i] < price) { support = swingLows[i]; supportKind = 'swing'; break; }
  }
  if (support == null) {
    let best = null;
    for (let i = 0; i < l.length; i++) if (l[i] < price && (best == null || l[i] > best)) best = l[i];
    if (best != null) { support = best; supportKind = '60-day low'; }
  }
  if (support == null && Number.isFinite(week52L) && week52L < price) {
    support = week52L; supportKind = '52-week low';
  }
  let resistance = null, resistanceKind = null;
  for (let i = swingHighs.length - 1; i >= 0; i--) {
    if (swingHighs[i] > price) { resistance = swingHighs[i]; resistanceKind = 'swing'; break; }
  }
  if (resistance == null) {
    let best = null;
    for (let i = 0; i < h.length; i++) if (h[i] > price && (best == null || h[i] < best)) best = h[i];
    if (best != null) { resistance = best; resistanceKind = '60-day high'; }
  }
  if (resistance == null && Number.isFinite(week52H) && week52H > price) {
    resistance = week52H; resistanceKind = '52-week high';
  }
  return { support, resistance, supportKind, resistanceKind };
}

// Both legs known: OI at least 100 and bid-ask no wider than 15% of mid.
// A known failure fails the pill. Nothing measured → unknown (omitted).
export function legsLiquid(call, put) {
  if (!call || !put) return null;
  const c = legLiquidity(call.bid, call.ask, call.mid, call.oi);
  const p = legLiquidity(put.bid, put.ask, put.mid, put.oi);
  const oiFail = (call.oi != null && Number(call.oi) < LIQ_THIN_OI) || (put.oi != null && Number(put.oi) < LIQ_THIN_OI);
  const spreadFail = c.wideSpread || p.wideSpread;
  if (oiFail || spreadFail) return false;
  const measured = call.oi != null && put.oi != null && c.spreadPct != null && p.spreadPct != null;
  return measured ? true : null;
}

// Daily candles → SMA of the most recent 200 closes, the last 30 Wilder ATRs
// (oldest-first), and 60-day swing support / resistance.
export function indicatorsFromCandles(raw) {
  if (!raw || typeof raw !== 'object') return null;
  if (raw.s === 'error' || raw.s === 'no_data') return null;
  if (!Array.isArray(raw.c)) return null;
  let h = Array.isArray(raw.h) ? raw.h.map(Number) : [];
  let l = Array.isArray(raw.l) ? raw.l.map(Number) : [];
  let c = raw.c.map(Number);
  if (Array.isArray(raw.t) && raw.t.length === c.length && h.length === c.length && l.length === c.length) {
    const idx = c.map((_, i) => i).sort((a, b) => Number(raw.t[a]) - Number(raw.t[b]));
    h = idx.map(i => h[i]);
    l = idx.map(i => l[i]);
    c = idx.map(i => c[i]);
  }
  let sma200 = NaN;
  if (c.length >= 200) {
    let sum = 0, ok = true;
    for (let i = c.length - 200; i < c.length; i++) {
      if (!Number.isFinite(c[i])) { ok = false; break; }
      sum += c[i];
    }
    if (ok) sma200 = sum / 200;
  }
  let atrSeries = [];
  if (h.length === c.length && l.length === c.length && c.length >= 14) {
    atrSeries = wilderAtrSeries(h, l, c, 14).slice(-30);
  }
  const swings = (h.length === c.length && l.length === c.length) ? swingLevels(h, l, 60) : swingLevels([], [], 60);
  const ema50 = c.length >= 50 ? emaFromCloses(c, 50) : NaN;
  const ema100 = c.length >= 100 ? emaFromCloses(c, 100) : NaN;
  return {
    sma200, atrSeries, ema50, ema100, closes: c.slice(),
    support: swings.support, resistance: swings.resistance,
    supportKind: swings.supportKind, resistanceKind: swings.resistanceKind,
    highs: h.length === c.length && l.length === c.length ? h : [],
    lows: h.length === c.length && l.length === c.length ? l : [],
  };
}

export async function loadCandleIndicators(ticker, env, opts = {}) {
  const getJson = opts.getJson;
  const symbol = String(ticker || '').toUpperCase();
  if (env && env.MD_TOKEN) {
    try {
      const raw = await getJson('https://api.marketdata.app/v1/stocks/candles/D/' + symbol + '/?countback=260&token=' + env.MD_TOKEN);
      const ind = indicatorsFromCandles(raw);
      if (ind) return {
        sma200: ind.sma200, atrSeries: ind.atrSeries, ema50: ind.ema50, ema100: ind.ema100,
        closes: ind.closes, source: 'marketdata',
        support: ind.support, resistance: ind.resistance,
        supportKind: ind.supportKind, resistanceKind: ind.resistanceKind,
        highs: ind.highs, lows: ind.lows,
      };
    } catch { /* TwelveData SMA + ATR below */ }
  }
  if (env && env.TD_KEY) {
    const country = '&country=United%20States';
    const smaData = await getJson('https://api.twelvedata.com/sma?symbol=' + symbol + '&interval=1day&time_period=200&outputsize=1' + country + '&apikey=' + env.TD_KEY).catch(() => ({ values: [] }));
    const atrData = await getJson('https://api.twelvedata.com/atr?symbol=' + symbol + '&interval=1day&time_period=14&outputsize=30' + country + '&apikey=' + env.TD_KEY).catch(() => ({ values: [] }));
    const smaVals = (smaData && smaData.values) || [];
    const sma200 = parseFloat(smaVals.length > 0 ? smaVals[0].sma : (smaData && smaData.sma));
    const atrSeries = ((atrData && atrData.values) || []).map(v => parseFloat(v.atr)).reverse();
    return { sma200, atrSeries, support: null, resistance: null, supportKind: null, resistanceKind: null, source: 'twelvedata' };
  }
  return { sma200: NaN, atrSeries: [], support: null, resistance: null, supportKind: null, resistanceKind: null, source: 'none' };
}

export function reportDatesToYmd(reportDate) {
  const arr = Array.isArray(reportDate) ? reportDate : (reportDate == null ? [] : [reportDate]);
  const out = [];
  for (const sec of arr) {
    const n = Number(sec);
    if (!Number.isFinite(n)) continue;
    const d = new Date(n * 1000);
    if (Number.isNaN(d.getTime())) continue;
    out.push(ymdUTC(d));
  }
  return out;
}

export function earliestOnOrAfter(dates, todayStr) {
  const fut = (dates || []).filter(d => typeof d === 'string' && d >= todayStr).sort();
  return fut[0] || null;
}

// Quarterly cadence: median gap when we have history, otherwise +91 days from the latest report.
export function estimateNextEarnings(dates, now) {
  const ds = (dates || []).filter(d => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d)).slice().sort();
  if (!ds.length) return null;
  const today = now instanceof Date ? now : new Date(now == null ? Date.now() : now);
  const todayStr = ymdUTC(today);
  const todayMs = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate());
  const upcoming = ds.filter(d => d >= todayStr);
  if (upcoming.length) return upcoming[0];
  let med = 91;
  if (ds.length >= 2) {
    const gaps = [];
    for (let i = 1; i < ds.length; i++) {
      gaps.push((Date.parse(ds[i] + 'T00:00:00Z') - Date.parse(ds[i - 1] + 'T00:00:00Z')) / 86400000);
    }
    gaps.sort((a, b) => a - b);
    const mid = gaps[Math.floor(gaps.length / 2)];
    if (mid && Number.isFinite(mid) && mid > 0) med = mid;
  }
  let nx = new Date(ds[ds.length - 1] + 'T00:00:00Z');
  let g = 0;
  while (nx.getTime() <= todayMs && g++ < 12) nx = new Date(nx.getTime() + med * 86400000);
  if (nx.getTime() <= todayMs) return null;
  return ymdUTC(nx);
}

function tdEarningsEntries(data) {
  if (!data) return [];
  if (Array.isArray(data)) return data;
  const e = data.earnings;
  if (Array.isArray(e)) return e;
  if (e && typeof e === 'object') {
    let o = [];
    for (const k of Object.keys(e)) {
      const v = e[k];
      if (Array.isArray(v)) o = o.concat(v);
      else if (v && v.date) o.push(v);
    }
    return o;
  }
  return [];
}

export function hardcodedEarningsDate(ticker, todayStr) {
  const row = EARNINGS_FALLBACK[String(ticker || '').toUpperCase()];
  if (!row || !row.date || row.date < todayStr) return null;
  return row;
}

export async function resolveEarningsDate(ticker, env, opts = {}) {
  const getJson = opts.getJson;
  const now = opts.now ? new Date(opts.now) : new Date();
  const todayStr = ymdUTC(now);
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) + 120 * 86400000);
  const endStr = ymdUTC(end);
  const symbol = String(ticker || '').toUpperCase();
  let mdFailed = !(env && env.MD_TOKEN);

  if (!mdFailed) {
    let forwardEmpty = false;
    try {
      const fwd = await getJson('https://api.marketdata.app/v1/stocks/earnings/' + symbol + '/?from=' + todayStr + '&to=' + endStr + '&token=' + env.MD_TOKEN);
      if (!fwd || fwd.s === 'error') mdFailed = true;
      else {
        const next = earliestOnOrAfter(reportDatesToYmd(fwd.reportDate), todayStr);
        if (next) return { date: next, source: 'marketdata', estimated: false };
        forwardEmpty = true;
      }
    } catch { mdFailed = true; }
    if (!mdFailed && forwardEmpty) {
      try {
        const hist = await getJson('https://api.marketdata.app/v1/stocks/earnings/' + symbol + '/?countback=8&token=' + env.MD_TOKEN);
        if (!hist || hist.s === 'error') mdFailed = true;
        else {
          const est = estimateNextEarnings(reportDatesToYmd(hist.reportDate), now);
          if (est) return { date: est, source: 'marketdata', estimated: true };
        }
      } catch { mdFailed = true; }
    }
  }

  if (env && env.TD_KEY) {
    try {
      const tdEnd = new Date(now.getTime() + 400 * 86400000);
      const calUrl = 'https://api.twelvedata.com/earnings_calendar?symbol=' + symbol + '&start_date=' + todayStr + '&end_date=' + ymdUTC(tdEnd) + '&apikey=' + env.TD_KEY;
      const futs = tdEarningsEntries(await getJson(calUrl)).map(x => x && x.date).filter(x => typeof x === 'string' && x >= todayStr).sort();
      if (futs.length) return { date: futs[0], source: 'twelvedata', estimated: false };
    } catch { /* history estimate next */ }
    try {
      const eUrl = 'https://api.twelvedata.com/earnings?symbol=' + symbol + '&outputsize=8&apikey=' + env.TD_KEY;
      const ds = tdEarningsEntries(await getJson(eUrl)).map(x => x && x.date).filter(x => typeof x === 'string');
      const est = estimateNextEarnings(ds, now);
      if (est) return { date: est, source: 'twelvedata', estimated: true };
    } catch { /* hardcoded table is the last resort */ }
  }

  const hard = hardcodedEarningsDate(symbol, todayStr);
  if (hard) return { date: hard.date, source: 'hardcoded', estimated: !!hard.estimated };
  return { date: null, source: 'none', estimated: false };
}

// ── True IV Rank ────────────────────────────────────────────────────────────────
// Laura's "don't buy LEAPS when IV is inflated" needs IMPLIED vol ranked over ~1 year.
// We sample ~30-day ATM IV weekly from MarketData's historical chains (cached in D1) and
// rank today's ATM IV within that window — E*Trade's IV Rank definition. Everything here is
// best-effort: any failure falls back to the caller's cross-strike proxy so scoring never breaks.
const IV_HIST_DAYS = 365, IV_MIN_SAMPLES = 20, IV_BACKFILL_MAX = 10, IV_BACKFILL_BATCH = 5;
function _ivYmd(d) { return d.getUTCFullYear() + '-' + ('0'+(d.getUTCMonth()+1)).slice(-2) + '-' + ('0'+d.getUTCDate()).slice(-2); }
// Most recent completed Friday on/before ms — a stable weekly grid (trading day) that doesn't drift day-to-day.
function _mostRecentFriday(ms) {
  const d = new Date(ms), back = (d.getUTCDay() + 2) % 7; // Fri->0, Sat->1, Sun->2, Mon->3, ...
  return new Date(d.getTime() - back * 86400000);
}
// ATM IV (%) = the IV of the strike nearest the underlying price.
function atmIvFromChain(chain, price) {
  if (!chain || !chain.strike || !chain.iv) return null;
  const norm = v => (v == null || isNaN(v) || v <= 0) ? null : (v <= 1 ? v * 100 : v);
  let px = price;
  if (px == null) px = Array.isArray(chain.underlyingPrice) ? chain.underlyingPrice[0] : chain.underlyingPrice;
  // Preferred: strike nearest the underlying price.
  if (px != null && !isNaN(px)) {
    let best = Infinity, iv = null;
    for (let i = 0; i < chain.strike.length; i++) {
      const s = chain.strike[i]; if (s == null) continue;
      const v = norm(chain.iv[i]); if (v == null) continue;
      const d = Math.abs(s - px);
      if (d < best) { best = d; iv = v; }
    }
    if (iv != null) return iv;
  }
  // Fallback (no underlying price — e.g. historical chains): the ~0.50-|delta| strike is ATM.
  if (chain.delta) {
    let best = Infinity, iv = null;
    for (let i = 0; i < chain.strike.length; i++) {
      const dl = chain.delta[i]; if (dl == null || isNaN(dl)) continue;
      const v = norm(chain.iv[i]); if (v == null) continue;
      const d = Math.abs(Math.abs(dl) - 0.5);
      if (d < best) { best = d; iv = v; }
    }
    if (iv != null) return iv;
  }
  // Last resort: median of all valid IVs on the chain.
  const ivs = [];
  for (let i = 0; i < chain.iv.length; i++) { const v = norm(chain.iv[i]); if (v != null) ivs.push(v); }
  if (!ivs.length) return null;
  ivs.sort((a, b) => a - b);
  return ivs[Math.floor(ivs.length / 2)];
}
// 52 stable weekly Fridays over the trailing year — anchored to calendar Fridays (a trading day), NOT to
// "today", so the set doesn't shift day-to-day and backfill settles to empty once a ticker is seeded.
function ivSampleDates() {
  const out = [], f = _mostRecentFriday(Date.now() - 86400000);
  for (let w = 0; w < 52; w++) out.push(_ivYmd(new Date(f.getTime() - w * 7 * 86400000)));
  return out;
}
// Store a sample. iv may be null → stored as a "checked, no data" marker so weekends/holidays/empties
// aren't re-fetched forever (which would stall backfill on the same oldest missing dates every request).
async function recordAtmIv(env, ticker, dateStr, iv) {
  if (!env || !env.DB || !dateStr) return;
  const val = (iv == null || isNaN(iv)) ? null : iv;
  try { await env.DB.prepare("INSERT OR IGNORE INTO iv_history (ticker, sample_date, atm_iv) VALUES (?, ?, ?)").bind(ticker, dateStr, val).run(); } catch (e) {}
}
// Bounded, best-effort backfill of missing weekly ATM-IV samples from historical ~30-DTE chains.
async function backfillIvHistory(env, ticker, max) {
  if (!env || !env.DB) return;
  let have = new Set();
  try {
    const rows = await env.DB.prepare("SELECT sample_date FROM iv_history WHERE ticker = ?").bind(ticker).all();
    ((rows && rows.results) || []).forEach(r => have.add(r.sample_date));
  } catch (e) { return; }
  const missing = ivSampleDates().filter(d => !have.has(d)).slice(0, max || IV_BACKFILL_MAX);
  if (!missing.length) return;
  // Throttled batches — one successful refresh seeds the year without a huge parallel burst.
  for (let i = 0; i < missing.length; i += IV_BACKFILL_BATCH) {
    const batch = missing.slice(i, i + IV_BACKFILL_BATCH);
    await Promise.all(batch.map(async (dateStr) => {
      const ch = await cachedFetch('https://api.marketdata.app/v1/options/chain/' + ticker + '/?date=' + dateStr + '&dte=30&side=put&token=' + env.MD_TOKEN).catch(() => null);
      if (ch == null) return; // fetch failed (rate limit / network) — leave the date missing so it retries next time
      await recordAtmIv(env, ticker, dateStr, atmIvFromChain(ch, null)); // real response → store the IV, or a null marker (holiday/no-data)
    }));
  }
}
// IV-rank state: {rank, source, samples}. Records today's ATM IV, then ranks it within the trailing 52
// weeks once >= IV_MIN_SAMPLES real samples exist. Under-seeded → source 'proxy' (caller keeps its proxy).
async function ivRankState(env, ticker, todayIv) {
  if (!env || !env.DB) return { rank: null, source: 'proxy', samples: 0 };
  try {
    const haveToday = todayIv != null && !isNaN(todayIv);
    if (haveToday) await recordAtmIv(env, ticker, _ivYmd(new Date()), todayIv);
    const since = _ivYmd(new Date(Date.now() - IV_HIST_DAYS * 86400000));
    const rows = await env.DB.prepare("SELECT atm_iv FROM iv_history WHERE ticker = ? AND sample_date >= ? AND atm_iv IS NOT NULL").bind(ticker, since).all();
    const vals = (((rows && rows.results) || []).map(r => r.atm_iv)).filter(v => v != null && !isNaN(v) && v > 0);
    const samples = vals.length; // real sample count — reported even when today's IV is momentarily null
    if (!haveToday || samples < IV_MIN_SAMPLES) return { rank: null, source: 'proxy', samples };
    let lo = Infinity, hi = -Infinity;
    for (const v of vals) { if (v < lo) lo = v; if (v > hi) hi = v; }
    const rank = hi > lo ? Math.min(100, Math.max(0, (todayIv - lo) / (hi - lo) * 100)) : 50;
    return { rank, source: 'true', samples };
  } catch (e) { return { rank: null, source: 'proxy', samples: 0 }; }
}

function scoreSynthChains(price, mr, expiry, dte, callChain, putChain, levelCtx) {
  const ctx = levelCtx || {};
  const out = { chainScored: false, expiry: expiry, dte: dte, mr: mr, pills: 'og',
    c1: mrBuyAGradeCriterion(mr, price, ctx.sma200, ctx.support), c2: null, c3: null, c4: null, c5: null, c6: null, c7: null,
    leaps: null, sameStrike: null, liq: null, oiPick: null,
    ivRank: null, netCostPct: null, score: null };
  let slCall = null, slPut = null, strike = null;
  if (callChain && callChain.strike && putChain && putChain.strike) {
    const putMap = {};
    for (let pi = 0; pi < putChain.strike.length; pi++) putMap[putChain.strike[pi]] = pi;
    let bestDist = Infinity, bestCI = -1, bestPI = -1;
    for (let i = 0; i < callChain.strike.length; i++) {
      const sk = callChain.strike[i];
      if (!(sk in putMap)) continue;
      const dist = Math.abs(sk - price);
      if (dist < bestDist) { bestDist = dist; bestCI = i; bestPI = putMap[sk]; }
    }
    if (bestCI >= 0) {
      strike = callChain.strike[bestCI];
      slCall = { strike, mid: callChain.mid ? callChain.mid[bestCI] : null, bid: callChain.bid ? callChain.bid[bestCI] : null, ask: callChain.ask ? callChain.ask[bestCI] : null, oi: callChain.openInterest ? callChain.openInterest[bestCI] : null };
      slPut  = { strike: putChain.strike[bestPI], mid: putChain.mid ? putChain.mid[bestPI] : null, bid: putChain.bid ? putChain.bid[bestPI] : null, ask: putChain.ask ? putChain.ask[bestPI] : null, oi: putChain.openInterest ? putChain.openInterest[bestPI] : null };
    }
  }
  if (!slCall || !slPut) return out;
  const netCost = (slCall.mid !== null && slPut.mid !== null) ? slCall.mid - slPut.mid : null;
  const netCostPct = (netCost !== null && price) ? (netCost / price * 100) : null;
  if (putChain && putChain.iv && putChain.iv.length > 0) {
    const ivs = [];
    for (let k = 0; k < putChain.iv.length; k++) { const v = putChain.iv[k]; if (v !== null && v !== undefined && !isNaN(v) && v > 0) ivs.push(v <= 1 ? v * 100 : v); }
    if (ivs.length > 0) { ivs.sort((a, b) => a - b); const atmIV = ivs[Math.floor(ivs.length / 2)]; const range = ivs[ivs.length - 1] - ivs[0]; out.ivRank = range > 0 ? Math.min(100, Math.max(0, (atmIV - ivs[0]) / range * 100)) : 50; }
  }
  out.netCostPct = netCostPct;
  out.strike = strike;
  out.atmOi = (slCall.oi != null && slPut.oi != null) ? Math.min(Number(slCall.oi), Number(slPut.oi)) : null;
  out.c2 = null; // IV Rank stays informational. A same-strike synthetic is roughly IV-neutral.
  out.leaps = dte == null || !Number.isFinite(Number(dte)) ? null : Number(dte) > 365;
  out.c3 = out.leaps;
  out.sameStrike = slCall.strike === slPut.strike;
  out.liq = legsLiquid(slCall, slPut);
  out.c4 = null; // net-debit cap is not a Laura rule
  out.c7 = null; // the old spread-only pill is replaced by the liquidity pill
  const graded = gradeFromParts(synthParts({
    mrPass: out.c1, leaps: out.leaps, sameStrike: out.sameStrike, liquidity: out.liq,
  }), out.c1, []);
  out.score = graded.score;
  out.total = graded.total;
  out.grade = graded.grade;
  out.chainScored = true;
  out.legOiSum = (Number(slCall.oi) || 0) + (Number(slPut.oi) || 0);
  out.tradeLegOi = { call: slCall.oi, put: slPut.oi };
  return out;
}

// Furthest LEAPS (DTE > 365) whose same-strike ATM open interest is at least 100.
// Walks from the furthest expiration and stops at the first that clears. If none
// of the scanned expirations clear, the furthest fetched chain is the fallback.
export const LEAPS_SCAN_CAP = 3;
export function leapsExpirations(expirations, now) {
  const list = (Array.isArray(expirations) ? expirations : []).filter(e => {
    const d = dteFromStr(e, now);
    return d != null && d > 365;
  });
  list.sort((a, b) => dteFromStr(b, now) - dteFromStr(a, now));
  return list;
}
export function chooseLeapsScan(scans) {
  if (!scans || !scans.length) return null;
  const hit = scans.find(s => s && s.atmOi != null && Number(s.atmOi) >= LIQ_THIN_OI);
  const chosen = hit || scans[0];
  return Object.assign({}, chosen, { oiPick: !!hit });
}

export {
  pickLeapsByGradeCompare,
  formatLeapsCompareSummary,
  formatLeapsCompareWhyLines,
  MSL_LEAPS_MIN_DTE,
  SYNTH_LEAPS_MIN_DTE,
  topTwoExpiries,
  pickLeapsFallbackExpiry,
  maxListedDte,
  noLeapsAvailabilityMessage,
} from './leaps-expiry-compare.mjs';

async function pickComparedLeapsExpiry({
  rawExpirations,
  minDte,
  leapsStrategy,
  scoreFn,
  scorePrefixArgs,
  loadLeapsChain,
  chainCache,
  now,
}) {
  const strategy = leapsStrategy || (minDte >= MSL_LEAPS_MIN_DTE ? 'msl' : 'synth');
  const exps = topTwoExpiries(rawExpirations, minDte, dteFromStr, now);
  if (!exps.length) {
    const maxDte = maxListedDte(rawExpirations, dteFromStr, now);
    return {
      pick: null,
      compare: null,
      compareLine: null,
      whyLines: [],
      leapsUnavailable: noLeapsAvailabilityMessage(minDte, maxDte),
    };
  }
  await Promise.all(exps.map(async (exp) => {
    if (!chainCache.has(exp)) chainCache.set(exp, await loadLeapsChain(exp));
  }));
  const candidates = [];
  for (const exp of exps) {
    const { call, put } = chainCache.get(exp) || {};
    const dte = dteFromStr(exp, now);
    const scored = scoreFn(...scorePrefixArgs, exp, dte, call, put);
    if (!scored || scored.score == null || !Number.isFinite(Number(scored.score))) continue;
    candidates.push({
      expiry: exp,
      dte,
      score: scored.score,
      grade: scored.grade,
      legOiSum: scored.legOiSum != null ? scored.legOiSum : 0,
      tradeLegOi: scored.tradeLegOi || null,
      call,
      put,
      probe: scored,
    });
  }
  if (!candidates.length) {
    const exp = exps[0];
    if (!chainCache.has(exp)) chainCache.set(exp, await loadLeapsChain(exp));
    const { call, put } = chainCache.get(exp) || {};
    const dte = dteFromStr(exp, now);
    const scored = scoreFn(...scorePrefixArgs, exp, dte, call, put);
    return {
      pick: { expiry: exp, dte, call, put, probe: scored, oiPick: false },
      compare: null,
      compareLine: null,
      whyLines: [],
    };
  }
  const { pick, compare } = pickLeapsByGradeCompare(candidates, { strategy });
  if (!pick) {
    const exp = exps[0];
    if (exp) {
      if (!chainCache.has(exp)) chainCache.set(exp, await loadLeapsChain(exp));
      const { call, put } = chainCache.get(exp) || {};
      return {
        pick: { expiry: exp, dte: dteFromStr(exp, now), call, put, probe: null, oiPick: false },
        compare: null,
        compareLine: null,
        whyLines: [],
      };
    }
    return { pick: null, compare: null, compareLine: null, whyLines: [] };
  }
  const expiryIso = (e) => (e && e.length >= 10 ? e.slice(0, 10) : e);
  const compareLine = candidates.length >= 2 && compare
    ? formatLeapsCompareSummary(compare, expiryIso)
    : null;
  const whyLines = compare ? formatLeapsCompareWhyLines(compare, expiryIso) : [];
  const chosen = candidates.find((c) => c.expiry === pick.expiry) || pick;
  return {
    pick: {
      expiry: chosen.expiry,
      dte: chosen.dte,
      call: chosen.call,
      put: chosen.put,
      probe: chosen.probe,
      oiPick: false,
    },
    compare,
    compareLine,
    whyLines,
  };
}

// Barchart-seeded 52-week IV High/Low per ticker (user-provided, from barchart.com Options Overview).
// Laura reads "Current IV%" (IV percentile / rank) to decide LEAPS vs stock; IV Rank only needs the
// 52-wk high/low, so we compute it LIVE from today's ~30-day ATM IV and self-correct the range on the fly.
const IV_SEED = {
  TSLA: { h: 64.73, l: 37.65 }, NVDA: { h: 54.93, l: 32.2 }, AMD:  { h: 90.89, l: 38.67 },
  MRVL: { h: 112.82, l: 41.8 }, PLTR: { h: 74.75, l: 40.69 }, ALAB: { h: 133.56, l: 63.74 },
  AVGO: { h: 64.55, l: 35.8 }, MU:   { h: 107.9, l: 41.89 }, GOOG: { h: 44.48, l: 25.14 },
  GOLD: { h: 78.48, l: 43.19 }, SLVR: { h: 101.53, l: 32.46 }, CRCL: { h: 116.64, l: 61.83 },
};
// Live IV Rank = (IV − 52wk low) / (52wk high − 52wk low) × 100 — Barchart's exact formula. Self-corrects:
// if live IV breaks past the seeded high/low, the range widens so the rank stays valid. Null = no seed.
function seedIvRank(ticker, liveIv) {
  const s = IV_SEED[ticker];
  if (!s || liveIv == null || isNaN(liveIv)) return null;
  const hi = Math.max(s.h, liveIv), lo = Math.min(s.l, liveIv);
  if (hi <= lo) return null;
  return Math.min(100, Math.max(0, (liveIv - lo) / (hi - lo) * 100));
}
// IV Rank with FORWARD ACCUMULATION: records today's live IV daily (iv_history), then computes the rank
// against the trailing-365-day high/low the app has collected. While young, it uses the Barchart SEED
// (widened by any collected extreme). Once it has ~a year of its own data (≥60 samples spanning ≥300d),
// it switches to its OWN trailing range — which ages out stale old extremes (auto-narrows) and retires
// the seed entirely, so it's self-maintaining from then on. Best-effort; returns null if uncomputable.
// Classify a live ATM IV against Barchart seeds and any accumulated high/low.
// source 'seed' = IV_SEED (widened by collected extremes while history is young)
// source 'accum' = trailing range once ≥60 samples span ≥300 days, or a seedless name with samples
// null = no seed and no samples → caller keeps the cross-strike proxy
export function resolveIvRankSource(ticker, liveIv, acc) {
  if (liveIv == null || isNaN(liveIv)) return null;
  const seed = IV_SEED[String(ticker || '').toUpperCase()];
  const cnt = acc && acc.count ? acc.count : 0;
  const spanDays = acc && acc.spanDays ? acc.spanDays : 0;
  const accHi = acc && acc.hi != null && !isNaN(acc.hi) ? acc.hi : null;
  const accLo = acc && acc.lo != null && !isNaN(acc.lo) ? acc.lo : null;
  const mature = cnt >= 60 && spanDays >= 300 && accHi != null && accLo != null;
  let hi, lo, source;
  if (mature) {
    hi = Math.max(accHi, liveIv); lo = Math.min(accLo, liveIv); source = 'accum';
  } else if (seed) {
    hi = Math.max(seed.h, accHi != null ? accHi : seed.h, liveIv);
    lo = Math.min(seed.l, accLo != null ? accLo : seed.l, liveIv);
    source = 'seed';
  } else if (cnt > 0 && accHi != null && accLo != null) {
    hi = Math.max(accHi, liveIv); lo = Math.min(accLo, liveIv); source = 'accum';
  } else {
    return null;
  }
  if (!(hi > lo)) return null;
  return { rank: Math.min(100, Math.max(0, (liveIv - lo) / (hi - lo) * 100)), source, samples: cnt };
}

async function computeIvRank(env, ticker, liveIv) {
  if (liveIv == null || isNaN(liveIv)) return null;
  let acc = null;
  if (env && env.DB) {
    try {
      await recordAtmIv(env, ticker, _ivYmd(new Date()), liveIv); // one sample per calendar day
      const since = _ivYmd(new Date(Date.now() - 365 * 86400000));
      const row = await env.DB.prepare("SELECT MIN(atm_iv) lo, MAX(atm_iv) hi, COUNT(*) c, MIN(sample_date) mn, MAX(sample_date) mx FROM iv_history WHERE ticker = ? AND sample_date >= ? AND atm_iv IS NOT NULL").bind(ticker, since).first();
      if (row && row.c) {
        let spanDays = 0;
        if (row.mn && row.mx) spanDays = Math.round((new Date(row.mx) - new Date(row.mn)) / 86400000);
        acc = { hi: row.hi, lo: row.lo, count: row.c, spanDays };
      }
    } catch (e) { /* accumulation is best-effort */ }
  }
  return resolveIvRankSource(ticker, liveIv, acc);
}

// One combined chain when CSP and CC share an expiry. Split into put + call.
// Fall back to side=put / side=call only when the payload has no side array.
async function loadNearTermChains(fetchChain, ticker, token, bestExpiry, ccExpiry) {
  const base = 'https://api.marketdata.app/v1/options/chain/' + ticker + '/?expiration=';
  const tok = '&token=' + token;
  const fetchSide = async (exp, side) => {
    try { return neutralOi(await fetchChain(base + exp + '&side=' + side + tok)); }
    catch (e) { return null; }
  };
  let putChain = null, callChain = null;
  if (bestExpiry && ccExpiry && bestExpiry === ccExpiry) {
    let both = null;
    try { both = await fetchChain(base + bestExpiry + tok); } catch (e) { both = null; }
    const split = splitChainBySide(both);
    if (split) {
      putChain = neutralOi(split.put);
      callChain = neutralOi(split.call);
    } else {
      putChain = await fetchSide(bestExpiry, 'put');
      callChain = await fetchSide(ccExpiry, 'call');
    }
  } else {
    if (bestExpiry) putChain = await fetchSide(bestExpiry, 'put');
    if (ccExpiry) callChain = await fetchSide(ccExpiry, 'call');
  }
  return { putChain, callChain };
}

const SCORE_CACHE_DDL = 'CREATE TABLE IF NOT EXISTS score_cache (ticker TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at INTEGER NOT NULL)';

async function ensureScoreCache(db) {
  if (!db) return;
  try { await db.prepare(SCORE_CACHE_DDL).run(); } catch (e) { /* table create is best-effort */ }
}

async function readScoreCache(env, ticker) {
  if (!env || !env.DB) return null;
  try {
    await ensureScoreCache(env.DB);
    const row = await env.DB.prepare('SELECT payload FROM score_cache WHERE ticker = ?').bind(ticker).first();
    if (!row || !row.payload) return null;
    return JSON.parse(row.payload);
  } catch (e) { return null; }
}

function mergeScoreCachePayload(prev, next) {
  const base = (prev && typeof prev === 'object') ? Object.assign({}, prev) : {};
  if (!next) return base;
  if (next.ccValid) {
    base.cc = next.cc;
    base.ccValid = true;
    base.ccExpiry = next.ccExpiry;
    base.ccDte = next.ccDte;
    base.ccStrike = next.ccStrike;
    base.ccPremium = next.ccPremium;
    base.ccPremPct = next.ccPremPct;
  }
  if (next.synthValid) {
    base.synth = next.synth;
    base.synthValid = true;
    if (next.leapsExpiry) base.leapsExpiry = next.leapsExpiry;
  }
  if (next.mslValid) {
    base.msl = next.msl;
    base.mslValid = true;
    if (next.leapsExpiry) base.leapsExpiry = next.leapsExpiry;
  }
  if (next.ivRank != null) {
    base.ivRank = next.ivRank;
    base.ivRankSource = next.ivRankSource;
    base.ivSamples = next.ivSamples;
  }
  if (next.chainScored) base.chainScored = true;
  if (next.snapshot && typeof next.snapshot === 'object') base.snapshot = next.snapshot;
  return base;
}

/** Persist last good dashboard row for full-score failure recovery (timeouts, upstream errors). */
function pickScoreCacheSnapshot(result) {
  if (!result || !Number.isFinite(result.price)) return null;
  try {
    return JSON.parse(JSON.stringify(result));
  } catch (e) {
    return null;
  }
}

function refreshScoreMrFromSnapshot(result, mrRecord) {
  if (!result || typeof result !== 'object') return result;
  const mrRec = mrRecord && typeof mrRecord === 'object' ? mrRecord : { value: finiteMr(mrRecord) };
  const levelCtx = { price: result.price, sma200: result.sma200, support: result.support };
  const out = Object.assign({}, result, {
    put: result.put ? Object.assign({}, result.put) : result.put,
    cc: result.cc ? Object.assign({}, result.cc) : result.cc,
    synth: result.synth ? Object.assign({}, result.synth) : result.synth,
    msl: result.msl ? Object.assign({}, result.msl) : result.msl,
  });
  if (out.put && out.put.pills === 'og') out.put = refreshCachedStrategy(out.put, 'put', mrRec, levelCtx);
  if (out.cc && out.cc.pills === 'og') out.cc = refreshCachedStrategy(out.cc, 'cc', mrRec, levelCtx);
  if (out.synth && out.synth.pills === 'og') out.synth = refreshCachedStrategy(out.synth, 'synth', mrRec, levelCtx);
  if (out.msl && out.msl.pills === 'og') out.msl = refreshCachedStrategy(out.msl, 'msl', mrRec, levelCtx);
  const n = finiteMr(mrRec.value);
  if (n != null) {
    out.meanRev = n;
    out.weeklyMeanRev = n;
  }
  return out;
}

/** When scoreTicker throws or times out, rebuild the API row from score_cache (+ live MR). */
export async function recoverScoreFromCache(ticker, env, mrRecord, reason) {
  const cached = await readScoreCache(env, ticker);
  if (!cached) return null;
  let base = null;
  if (cached.snapshot && Number.isFinite(cached.snapshot.price)) {
    base = JSON.parse(JSON.stringify(cached.snapshot));
    base.ticker = ticker;
  } else if (cachedCcUsable(cached) || (cached.synth && cached.synth.chainScored) || (cached.msl && cached.msl.chainScored)) {
    base = {
      ticker,
      put: { pills: 'og', score: 0, total: 4 },
      cc: { pills: 'og', score: 0, total: 4 },
      synth: { pills: 'og', chainScored: false, score: 0, total: 3 },
      msl: { pills: 'og', chainScored: false, score: 0, total: 5 },
      chainScored: false,
      expirations: (cached.snapshot && cached.snapshot.expirations) || [],
    };
    if (cached.snapshot) {
      Object.assign(base, cached.snapshot);
      base.ticker = ticker;
    }
    if (!Number.isFinite(base.price) && env) {
      try {
        const quote = await loadQuote(ticker, env, {
          getJson: async (u) => {
            const r = await fetch(u);
            if (!r.ok) throw new Error('quote fetch failed');
            return r.json();
          },
        });
        if (quote && Number.isFinite(quote.price)) {
          base.price = quote.price;
          base.change = quote.change;
          base.changePct = quote.changePct;
          base.week52H = quote.week52H;
          base.week52L = quote.week52L;
        }
      } catch (e) { /* quote-only recovery is best-effort */ }
    }
    base = backfillFromScoreCache(base, cached, mrRecord);
  } else {
    return null;
  }
  if (!base || !Number.isFinite(base.price)) return null;
  const out = refreshScoreMrFromSnapshot(base, mrRecord);
  out.staleFromCache = true;
  out.staleChains = true;
  out.scoreWarning = reason || 'Live refresh failed';
  out.ccFromCache = true;
  out.synthFromCache = true;
  out.mslFromCache = true;
  out.putFromCache = true;
  return out;
}

async function writeScoreCache(env, ticker, partial) {
  if (!env || !env.DB || !partial) return;
  try {
    await ensureScoreCache(env.DB);
    let prev = null;
    try {
      const row = await env.DB.prepare('SELECT payload FROM score_cache WHERE ticker = ?').bind(ticker).first();
      if (row && row.payload) prev = JSON.parse(row.payload);
    } catch (e) { prev = null; }
    const merged = mergeScoreCachePayload(prev, partial);
    await env.DB.prepare(
      'INSERT OR REPLACE INTO score_cache (ticker, payload, updated_at) VALUES (?, ?, ?)'
    ).bind(ticker, JSON.stringify(merged), Date.now()).run();
  } catch (e) { /* cache write is best-effort */ }
}

function refreshCachedStrategy(part, kind, mr, levelCtx) {
  if (!part || part.pills !== 'og') return part;
  const mrRec = (mr && typeof mr === 'object') ? mr : { value: finiteMr(mr) };
  const n = finiteMr(mrRec.value != null ? mrRec.value : mrRec);
  const now = Date.now();
  const lvl = levelCtx || {};
  if (kind === 'put') {
    const c2 = mrEffectivePass(n, 'bull', mrRec, now, lvl);
    const c8 = part.c8;
    const c4 = part.c4;
    const c7 = part.c7;
    const graded = gradeFromParts(cspParts({
      mrPass: c2, breakeven: c8, earn: c4, dte: c7,
    }), c2, []);
    const struct = sumGradeParts(cspParts({
      mrPass: null, breakeven: c8, earn: c4, dte: c7,
    }));
    const folded = liveMrScore({
      structureScore: struct.score, structureTotal: struct.total,
      mr: n, direction: 'bull', mrRecord: mrRec, nowMs: now,
      price: lvl.price, sma200: lvl.sma200, support: lvl.support,
    });
    return Object.assign({}, part, {
      c2, score: graded.score, total: graded.total, grade: graded.grade, action: folded.action,
    });
  }
  if (kind === 'cc') {
    const c2 = mrEffectivePass(n, 'call', mrRec, now);
    const resist = part.resist === true || part.resist === false ? part.resist : part.c3;
    const caps = ccLetterCaps({
      mrStale: isMrStale(mrRec, now),
      upDayFail: part.upDayPass === false,
      strikeTooClose: part.strikeTooClose === true,
    });
    const graded = gradeFromParts(ccParts({
      mrPass: c2, resist, earn: part.c4, dte: part.c7,
    }), c2, caps);
    const struct = sumGradeParts(ccParts({ mrPass: null, resist, earn: part.c4, dte: part.c7 }));
    const folded = liveMrScore({
      structureScore: struct.score, structureTotal: struct.total, mr: n, direction: 'call', mrRecord: mrRec, nowMs: now,
      entryBlocked: { upDayFail: part.upDayPass === false, strikeTooClose: part.strikeTooClose === true },
    });
    return Object.assign({}, part, {
      c2, c3: resist, resist, score: graded.score, total: graded.total, grade: graded.grade, action: folded.action,
    });
  }
  if (kind === 'synth') {
    const c1 = mrEffectivePass(n, 'bull', mrRec, now, lvl);
    const leaps = part.leaps === true || part.leaps === false ? part.leaps : part.c3;
    const graded = gradeFromParts(synthParts({
      mrPass: c1, leaps, sameStrike: part.sameStrike, liquidity: part.liq,
    }), c1, []);
    const struct = sumGradeParts(synthParts({
      mrPass: null, leaps, sameStrike: part.sameStrike, liquidity: part.liq,
    }));
    const folded = liveMrScore({
      structureScore: struct.score, structureTotal: struct.total, mr: n, direction: 'bull', mrRecord: mrRec, nowMs: now,
      price: lvl.price, sma200: lvl.sma200, support: lvl.support,
    });
    return Object.assign({}, part, {
      c1, mr: n, leaps, c3: leaps, chainScored: part.chainScored !== false,
      score: graded.score, total: graded.total, grade: graded.grade, action: folded.action,
    });
  }
  if (kind === 'msl') {
    const c1 = mrEffectivePass(n, 'bull', mrRec, now, lvl);
    const threeXPass = part.threeXPass === true || part.threeXPass === false
      ? part.threeXPass
      : (part.threeXFail === true ? false : (part.threeXFail === false ? true : null));
    const caps = mslLetterCaps({ threeXFail: part.threeXFail });
    const graded = gradeFromParts(mslParts({
      mrPass: c1, creditWidth: part.c2, ie: part.c3, riskBe: part.c8, threeX: threeXPass,
    }), c1, caps);
    const struct = sumGradeParts(mslParts({
      mrPass: null, creditWidth: part.c2, ie: part.c3, riskBe: part.c8, threeX: threeXPass,
    }));
    const folded = liveMrScore({
      structureScore: struct.score, structureTotal: struct.total, mr: n, direction: 'bull', mrRecord: mrRec, nowMs: now,
      price: lvl.price, sma200: lvl.sma200, support: lvl.support,
    });
    return Object.assign({}, part, {
      c1, mr: n, threeXPass, chainScored: true, weighted: graded.score,
      score: graded.score, total: graded.total, grade: graded.grade, action: folded.action,
    });
  }
  return part;
}

function cachedCcUsable(cached) {
  if (!cached || cached.ccValid === false || !cached.cc) return false;
  return cached.ccStrike != null || cached.ccPremium != null || cached.cc.c5 != null || cached.cc.c6 != null;
}

// Fill CC / Synth / MSL from a score_cache row when this cycle's chains failed.
// MR criteria are recomputed from the live reading so a stale cache doesn't keep yesterday's timing.
export function backfillFromScoreCache(live, cached, mr) {
  if (!live || !cached) return live;
  const n = finiteMr(mr && typeof mr === 'object' && Object.prototype.hasOwnProperty.call(mr, 'value') ? mr.value : mr);
  const rawExps = live.expirations || [];
  function resolveCachedExpiry(exp) {
    return matchApiExpiry(rawExps, exp) || exp;
  }
  const out = Object.assign({}, live, {
    cc: live.cc ? Object.assign({}, live.cc) : live.cc,
    synth: live.synth ? Object.assign({}, live.synth) : live.synth,
    msl: live.msl ? Object.assign({}, live.msl) : live.msl,
  });
  const levelCtx = { price: out.price, sma200: out.sma200, support: out.support };
  let filled = false;
  const ccBlank = out.ccStrike == null && out.ccPremium == null && (!out.cc || (out.cc.c5 == null && out.cc.c6 == null));
  const ccMissing = out.ccChainOk === false || (out.ccChainOk == null && ccBlank);
  if (ccMissing && cachedCcUsable(cached) && cached.cc && cached.cc.pills === 'og') {
    out.cc = refreshCachedStrategy(cached.cc, 'cc', n, levelCtx);
    if (cached.ccExpiry != null) out.ccExpiry = cached.ccExpiry;
    if (cached.ccDte != null) out.ccDte = cached.ccDte;
    if (cached.ccStrike != null) out.ccStrike = cached.ccStrike;
    if (cached.ccPremium != null) out.ccPremium = cached.ccPremium;
    if (cached.ccPremPct != null) out.ccPremPct = cached.ccPremPct;
    out.ccFromCache = true;
    filled = true;
  }
  if ((!out.synth || !out.synth.chainScored) && cached.synth && cached.synth.chainScored && cached.synth.pills === 'og') {
    out.synth = refreshCachedStrategy(cached.synth, 'synth', n, levelCtx);
    out.synthFromCache = true;
    if (cached.leapsExpiry) {
      const resolved = resolveCachedExpiry(cached.leapsExpiry);
      if (!out.mslExpiry) out.mslExpiry = resolved;
      if (!out.synthExpiry) out.synthExpiry = resolved;
    }
    filled = true;
  }
  if ((!out.msl || !out.msl.chainScored) && cached.msl && cached.msl.chainScored && cached.msl.pills === 'og') {
    out.msl = refreshCachedStrategy(cached.msl, 'msl', n, levelCtx);
    if (cached.leapsExpiry) {
      const resolved = resolveCachedExpiry(cached.leapsExpiry);
      out.mslExpiry = resolved;
      if (!out.synthExpiry) out.synthExpiry = resolved;
    }
    out.mslFromCache = true;
    filled = true;
  }
  if (filled) {
    out.staleChains = true;
    if (out.ivRank == null && cached.ivRank != null) {
      out.ivRank = cached.ivRank;
      if (cached.ivRankSource) out.ivRankSource = cached.ivRankSource;
    }
    out.chainScored = !!(out.synth && out.synth.chainScored && out.msl && out.msl.chainScored);
  }
  return out;
}

export async function scoreTicker(ticker, env, mrRecord) {
  const scoreNow = Date.now();
  const dataSources = { quote: 'marketdata', candles: 'none', earnings: 'none', chainMode: 'cached' };
  // Same cache + chain mode=cached path as the module helper, plus telemetry for this ticker.
  async function cachedFetch(url) {
    if (env.SCORES_INVOCATION_BUDGET) budgetSpend(env.SCORES_INVOCATION_BUDGET, 'fetch', 1);
    return sharedCachedFetch(url, {
      onChainMode(mode) { if (mode === 'live') dataSources.chainMode = 'live'; },
    });
  }

  // Quote, SMA-200, and ATR come from MarketData daily candles (TwelveData only if that fails).
  // Mean Reversion is the caller's TradingView webhook or manual entry — not a local proxy.
  const meanRev = finiteMr(mrRecord && mrRecord.value);
  const weeklyMeanRev = meanRev;
  const mrStaleFlag = meanRev != null && isMrStale(mrRecord || {}, scoreNow);
  const ethMr = meanRev == null ? null : {
    value: meanRev,
    signal: (mrRecord && mrRecord.signal) || (meanRev <= -2 ? 'buy' : (meanRev >= 2 ? 'sell' : 'neutral')),
    interval: (mrRecord && mrRecord.interval) || null,
    source: (mrRecord && mrRecord.source) || 'webhook',
    updatedAt: mrRecord && mrRecord.updatedAt != null ? mrRecord.updatedAt : null,
    barKey: mrRecord && mrRecord.barKey != null ? mrRecord.barKey : null,
    stale: mrStaleFlag,
    pendingNote: mrStaleFlag ? formatMrPendingCt(scoreNow) : null,
  };
  async function loadFourHourWithinBudget() {
    let timer;
    try {
      return await Promise.race([
        loadFourHourExtendedCandles(ticker, cachedFetch, env),
        new Promise((resolve) => {
          timer = setTimeout(() => resolve(null), SCORE_FOUR_H_SR_BUDGET_MS);
        }),
      ]);
    } catch (e) {
      return null;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  const [quote, candles, fourHour] = await Promise.all([
    loadQuote(ticker, env, { getJson: cachedFetch }),
    loadCandleIndicators(ticker, env, { getJson: cachedFetch }),
    loadFourHourWithinBudget(),
  ]);
  dataSources.quote = quote.source;
  dataSources.candles = candles.source;

  const price = quote.price;
  const change = quote.change;
  const changePct = quote.changePct;
  const week52H = quote.week52H;
  const week52L = quote.week52L;
  const sma200 = candles.sma200;
  const atrSeries = candles.atrSeries || [];
  let support = null;
  let resistance = null;
  let supportKind = null;
  let resistanceKind = null;
  let support2 = null;
  let resistance2 = null;
  let support2Kind = null;
  let resistance2Kind = null;
  let supportStrong = false;
  let resistanceStrong = false;
  let support2Strong = false;
  let resistance2Strong = false;
  let srSource = 'none';
  if (Number.isFinite(price)) {
    const lvl = resolveLauraLevels({
      price,
      fourHour,
      sma200,
      ema50: candles.ema50,
      ema100: candles.ema100,
      week52H,
      week52L,
      dailyHighs: candles.highs,
      dailyLows: candles.lows,
      swingLevelsFn: swingLevels,
      ccFixedResistanceFn: ccFixedResistance,
    });
    support = lvl.support;
    resistance = lvl.resistance;
    supportKind = lvl.supportKind;
    resistanceKind = lvl.resistanceKind;
    support2 = lvl.support2;
    resistance2 = lvl.resistance2;
    support2Kind = lvl.support2Kind;
    resistance2Kind = lvl.resistance2Kind;
    supportStrong = !!lvl.supportStrong;
    resistanceStrong = !!lvl.resistanceStrong;
    support2Strong = !!lvl.support2Strong;
    resistance2Strong = !!lvl.resistance2Strong;
    srSource = lvl.source || lvl.fourHourVia || 'none';
    if (fourHour && fourHour.via) dataSources.sr4h = fourHour.via;
    dataSources.supportResistance = srSource;
  }

  // Phase 2: expirations. ATR already came off the daily candles.
  let expData = null;
  let expirationsFetchErr = null;
  try {
    expData = await cachedFetch('https://api.marketdata.app/v1/options/expirations/' + ticker + '/?token=' + env.MD_TOKEN);
  } catch (e) {
    expirationsFetchErr = e;
    expData = { expirations: [] };
  }
  const rawExpirations = (expData && expData.expirations) || [];
  // Raw API dates only — Thursday settlement for monthlies. Friday labels are display-only
  // (see options-expiry-api.mjs). Normalizing Thu→Fri broke chain requests (404 / no_data).
  const expirations = rawExpirations;

  // CSP and CC share the strict 30–45 window. When the expiry matches, one
  // combined chain covers both sides. Nothing outside 30–45 is selected.
  let bestExpiry = findBestExpiry(expirations, 30, 45);
  let ccExpiry = bestExpiry;

  const dte = bestExpiry ? dteFromStr(bestExpiry) : null;

  // Next earnings: MarketData reportDate first, then TwelveData, then the hardcoded table.
  // Any failure leaves the date null so the criterion shows "verify", never a false "clear".
  let nextEarnings = null;
  try {
    const earned = await resolveEarningsDate(ticker, env, { getJson: cachedFetch });
    nextEarnings = earned.date;
    dataSources.earnings = earned.source;
  } catch (e) { nextEarnings = null; dataSources.earnings = 'none'; }

  const earningsRisk = (bestExpiry && nextEarnings) ? (nextEarnings < bestExpiry) : null;
  let bestPremium = null, bestStrike = null, bestDelta = null, ivRank = null, todayAtmIv = null;
  const near = await loadNearTermChains(cachedFetch, ticker, env && env.MD_TOKEN, bestExpiry, ccExpiry);
  const putChain = near.putChain;
  const callChain = near.callChain;

  if (putChain) {
    try {
      // ~30–45 DTE ATM IV — the live input to Barchart-seeded IV Rank (computeIvRank).
      todayAtmIv = atmIvFromChain(putChain, price);
      // Cross-strike proxy, used only when this ticker has no Barchart seed and no accumulated range.
      if (putChain?.iv?.length > 0) {
        const ivs = putChain.iv.filter(v => v !== null && v !== undefined && !isNaN(v) && v > 0)
          .map(v => v <= 1 ? v * 100 : v).sort((a, b) => a - b);
        if (ivs.length > 0) {
          const atmIV = ivs[Math.floor(ivs.length / 2)];
          const ivRange = ivs[ivs.length - 1] - ivs[0];
          ivRank = ivRange > 0 ? Math.min(100, Math.max(0, (atmIV - ivs[0]) / ivRange * 100)) : 50;
        }
      }

      // Best strike near delta 0.20
      if (putChain?.strike) {
        let bestDiff = Infinity;
        for (let i = 0; i < putChain.strike.length; i++) {
          const delta = putChain.delta ? putChain.delta[i] : null;
          if (delta === null) continue;
          const diff = Math.abs(Math.abs(delta) - 0.20);
          if (diff < bestDiff) {
            bestDiff = diff;
            bestStrike = putChain.strike[i];
            bestDelta = delta;
            bestPremium = putChain.mid ? putChain.mid[i] : null;
          }
        }
      }
    } catch (e) { /* options unavailable */ }
  }

  // If chain returned valid data, persist to D1 for weekend/off-hours fallback
  if (ivRank !== null && env?.DB) {
    try {
      await env.DB.prepare(
        "INSERT OR REPLACE INTO chain_cache (ticker, iv_rank, best_strike, best_premium, best_delta, prem_pct, earnings_risk, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(ticker, ivRank, bestStrike, bestPremium, bestDelta,
        (bestPremium && price) ? (bestPremium / price * 100) : null,
        earningsRisk === null ? null : (earningsRisk ? 1 : 0),
        Date.now()
      ).run();
    } catch (e) { /* cache write failed — non-critical */ }
  }

  // If chain returned no IV data, fall back to last-known cached values from D1
  if (ivRank === null && env?.DB) {
    try {
      const cached = await env.DB.prepare(
        "SELECT iv_rank, best_strike, best_premium, best_delta, prem_pct, earnings_risk FROM chain_cache WHERE ticker = ?"
      ).bind(ticker).first();
      if (cached && cached.iv_rank !== null) {
        ivRank = cached.iv_rank;
        if (bestStrike === null) bestStrike = cached.best_strike;
        if (bestPremium === null) bestPremium = cached.best_premium;
        if (bestDelta === null) bestDelta = cached.best_delta;
      }
    } catch (e) { /* cache read failed — non-critical */ }
  }

  const premPct = (bestPremium && price) ? (bestPremium / price * 100) : null;

  // Covered call: nearby resistance strike, else best credit in the 5–8% OTM band.
  let ccDte = ccExpiry ? dteFromStr(ccExpiry) : null;
  let ccEarnRisk = (ccExpiry && nextEarnings) ? (nextEarnings < ccExpiry) : null;
  let ccStrike = null, ccDelta = null, ccPremium = null, ccStrikePickNote = '';
  let ccBid = null, ccAsk = null;
  if (callChain && callChain.strike) {
    try {
      const picked = pickCoveredCallStrike(callChain.strike, resistance, price, {
        mids: callChain.mid,
        bids: callChain.bid,
        asks: callChain.ask,
      });
      if (picked.idx >= 0) {
        ccStrike = picked.strike;
        ccDelta = callChain.delta ? callChain.delta[picked.idx] : null;
        ccPremium = callChain.mid ? callChain.mid[picked.idx] : null;
        ccBid = callChain.bid ? callChain.bid[picked.idx] : null;
        ccAsk = callChain.ask ? callChain.ask[picked.idx] : null;
        if (picked.note) ccStrikePickNote = picked.note;
      }
    } catch (e) { /* options unavailable */ }
  }
  const ccPremPct = (ccPremium && price) ? (ccPremium / price * 100) : null;
  const ccThinPrem = incomePremiumThin(ccPremium, price);
  const ccWideSpr = incomeSpreadWide(ccBid, ccAsk, ccPremium);
  const ccResist = ccNearResistance(ccStrike, resistance);
  const ccPerfection = ccStrikeSmaPass(ccStrike, sma200);
  const ccUpDay = ccUpDayPass(change);
  const ccTooClose = ccStrikeTooClose(ccStrike, price);
  const ccCaps = ccLetterCaps({
    mrStale: mrStaleFlag,
    upDayFail: ccUpDay === false,
    strikeTooClose: ccTooClose === true,
    thinPremium: ccThinPrem,
    wideSpread: ccWideSpr,
  });

  // Four Laura pills each. Price vs the 200 SMA is not a CSP or CC test.
  const mrLevel = { price, sma200, support };

  const put_c1 = null;
  const put_c2 = mrEffectivePass(meanRev, 'bull', mrRecord, scoreNow, mrLevel);
  const put_c3 = null;
  const put_c4 = earningsRisk === null ? null : !earningsRisk;
  const put_c5 = null;
  const put_c6 = null;
  const put_c7 = incomeDtePass(dte, bestExpiry);
  const put_c8 = cspBreakevenPass(bestStrike, bestPremium, sma200, support);
  const putGraded = gradeFromParts(cspParts({
    mrPass: put_c2, breakeven: put_c8, earn: put_c4, dte: put_c7,
  }), put_c2, []);
  const putStruct = sumGradeParts(cspParts({
    mrPass: null, breakeven: put_c8, earn: put_c4, dte: put_c7,
  }));
  const putFold = liveMrScore({
    structureScore: putStruct.score, structureTotal: putStruct.total,
    mr: meanRev, direction: 'bull', mrRecord, nowMs: scoreNow,
    price, sma200, support,
  });

  const cc_c1 = null;
  const cc_c2 = mrEffectivePass(meanRev, 'call', mrRecord, scoreNow);
  const cc_c3 = ccResist;
  const cc_c4 = ccEarnRisk === null ? null : !ccEarnRisk;
  const cc_c5 = null;
  const cc_c6 = null;
  const cc_c7 = incomeDtePass(ccDte, ccExpiry);
  const ccGraded = gradeFromParts(ccParts({
    mrPass: cc_c2, resist: cc_c3, earn: cc_c4, dte: cc_c7,
  }), cc_c2, ccCaps);
  const ccStruct = sumGradeParts(ccParts({
    mrPass: null, resist: cc_c3, earn: cc_c4, dte: cc_c7,
  }));
  const ccFold = liveMrScore({
    structureScore: ccStruct.score, structureTotal: ccStruct.total,
    mr: meanRev, direction: 'call', mrRecord, nowMs: scoreNow,
    entryBlocked: { upDayFail: ccUpDay === false, strikeTooClose: ccTooClose === true },
  });

  // Auto-pick: score the two furthest LEAPS per strategy (SL >365d, MSL >730d), pick higher grade.
  async function loadLeapsChain(exp) {
    const apiExp = chainExpirationParam(exp, rawExpirations);
    const base = 'https://api.marketdata.app/v1/options/chain/' + ticker + '/?expiration=' + apiExp + '&token=' + env.MD_TOKEN;
    const both = await cachedFetch(base).catch(() => null);
    const split = splitChainBySide(both);
    if (split) return { call: neutralOi(split.call), put: neutralOi(split.put) };
    const sideBase = base + '&';
    const [lc, lp] = await Promise.all([
      cachedFetch(sideBase + 'side=call').catch(() => null),
      cachedFetch(sideBase + 'side=put').catch(() => null),
    ]);
    return { call: neutralOi(lc), put: neutralOi(lp) };
  }
  const leapsChainCache = new Map();
  const leapsNow = new Date(scoreNow);
  const synthExpList = topTwoExpiries(expirations, SYNTH_LEAPS_MIN_DTE, dteFromStr, leapsNow);
  const mslExpList = topTwoExpiries(expirations, MSL_LEAPS_MIN_DTE, dteFromStr, leapsNow);
  const leapsExpUnion = [...new Set([...synthExpList, ...mslExpList])];
  const seededIvPromise = computeIvRank(env, ticker, todayAtmIv);
  await mapLimit(leapsExpUnion, 2, async (exp) => {
    if (!leapsChainCache.has(exp)) leapsChainCache.set(exp, await loadLeapsChain(exp));
  });
  const [synthLeaps, mslLeaps] = await Promise.all([
    pickComparedLeapsExpiry({
      rawExpirations: expirations,
      minDte: SYNTH_LEAPS_MIN_DTE,
      leapsStrategy: 'synth',
      scoreFn: (p, mrArg, exp, dte, call, put) => scoreSynthChains(p, mrArg, exp, dte, call, put, mrLevel),
      scorePrefixArgs: [price, weeklyMeanRev],
      loadLeapsChain,
      chainCache: leapsChainCache,
      now: leapsNow,
    }),
    pickComparedLeapsExpiry({
      rawExpirations: expirations,
      minDte: MSL_LEAPS_MIN_DTE,
      leapsStrategy: 'msl',
      scoreFn: (p, mrArg, exp, dte, call, put) => scoreMslChains(p, mrArg, exp, dte, call, put, week52H, mrLevel),
      scorePrefixArgs: [price, meanRev],
      loadLeapsChain,
      chainCache: leapsChainCache,
      now: leapsNow,
    }),
  ]);
  const synthPick = synthLeaps.pick;
  const mslPick = mslLeaps.pick;
  let synthExpiry = synthPick ? synthPick.expiry : null;
  let synthDte = synthPick ? synthPick.dte : null;
  let leapsCall = synthPick ? synthPick.call : null;
  let leapsPut = synthPick ? synthPick.put : null;
  let mslExpiry = mslPick ? mslPick.expiry : synthExpiry;
  let leapsDte = mslPick ? mslPick.dte : synthDte;
  let mslCall = mslPick ? mslPick.call : leapsCall;
  let mslPut = mslPick ? mslPick.put : leapsPut;
  let synthCh = scoreSynthChains(price, weeklyMeanRev, null, null, null, null, mrLevel);
  if (synthPick) {
    synthCh = synthPick.probe || synthCh;
    synthCh.oiPick = synthPick.oiPick;
  }
  let mslCh = scoreMslChains(price, meanRev, mslExpiry, leapsDte, mslCall, mslPut, week52H, mrLevel);
  if (mslPick && mslPick.probe) mslCh = mslPick.probe;
  if (ivRank === null && synthCh.ivRank !== null) ivRank = synthCh.ivRank; // proxy until a seed/accum rank exists
  // Barchart IV_SEED (source 'seed') or a mature self-collected range (source 'accum').
  // 'proxy' only when this ticker has neither a seed nor accumulated samples.
  let ivRankSource = 'proxy';
  let ivSamples = 0;
  const seededIv = await seededIvPromise;
  if (seededIv && seededIv.rank != null && (seededIv.source === 'seed' || seededIv.source === 'accum')) {
    ivRank = seededIv.rank;
    ivRankSource = seededIv.source;
    ivSamples = seededIv.samples || 0;
  }
  const chainScored = !!(synthCh.chainScored && mslCh.chainScored);

  const synthMrPass = mrEffectivePass(meanRev, 'bull', mrRecord, scoreNow, mrLevel);
  const synthGraded = gradeFromParts(synthParts({
    mrPass: synthMrPass, leaps: synthCh.leaps, sameStrike: synthCh.sameStrike, liquidity: synthCh.liq,
  }), synthMrPass, []);
  const synthStruct = sumGradeParts(synthParts({
    mrPass: null, leaps: synthCh.leaps, sameStrike: synthCh.sameStrike, liquidity: synthCh.liq,
  }));
  const synthFold = liveMrScore({
    structureScore: synthStruct.score, structureTotal: synthStruct.total, mr: meanRev, direction: 'bull', mrRecord, nowMs: scoreNow,
    price, sma200, support,
  });
  const mslCaps = mslLetterCaps({ threeXFail: mslCh.threeXFail });
  const mslMrPass = mrEffectivePass(meanRev, 'bull', mrRecord, scoreNow, mrLevel);
  const mslGraded = gradeFromParts(mslParts({
    mrPass: mslMrPass, creditWidth: mslCh.c2, ie: mslCh.c3, riskBe: mslCh.c8, threeX: mslCh.threeXPass,
  }), mslMrPass, mslCaps);
  const mslStruct = sumGradeParts(mslParts({
    mrPass: null, creditWidth: mslCh.c2, ie: mslCh.c3, riskBe: mslCh.c8, threeX: mslCh.threeXPass,
  }));
  const mslFold = liveMrScore({
    structureScore: mslStruct.score, structureTotal: mslStruct.total, mr: meanRev, direction: 'bull', mrRecord, nowMs: scoreNow,
    price, sma200, support,
  });
  // Structure badge stays Ideal/Watch/Wait (MR excluded). `action` is the MR pill:
  // ENTRY READY, WAIT FOR MR, or CONFIRM MR when no webhook/manual reading exists yet.
  // The letter grade includes MR and is capped at B until MR passes.
  const putBadge = structureBadgeBand({
    structScore: putStruct.score, structTotal: putStruct.total,
    grade: putGraded.grade, action: putFold.action,
    score: putGraded.score, total: putGraded.total,
  });
  const ccBadge = structureBadgeBand({
    structScore: ccStruct.score, structTotal: ccStruct.total,
    grade: ccGraded.grade, action: ccFold.action,
    score: ccGraded.score, total: ccGraded.total,
  });
  const synthBadge = structureBadgeBand({
    structScore: synthStruct.score, structTotal: synthStruct.total,
    grade: synthGraded.grade, action: synthFold.action,
    score: synthGraded.score, total: synthGraded.total,
  });
  const mslBadge = structureBadgeBand({
    structScore: mslStruct.score, structTotal: mslStruct.total,
    grade: mslGraded.grade, action: mslFold.action,
    score: mslGraded.score, total: mslGraded.total,
  });

  const ccLive = !!(callChain && Array.isArray(callChain.strike) && callChain.strike.length);
  const synthLive = !!synthCh.chainScored;
  const mslLive = !!mslCh.chainScored;

  let result = {
    ticker,
    price, change, changePct, week52H, week52L, meanRev, weeklyMeanRev, ethMr, sma200,
    support, resistance, supportKind, resistanceKind,
    support2, resistance2, support2Kind, resistance2Kind,
    supportStrong, resistanceStrong, support2Strong, resistance2Strong,
    srSource,
    ivRank, ivRankSource, ivSamples, expiry: bestExpiry, dte, bestStrike, bestPremium, premPct, earningsRisk, nextEarnings,
    atrSeries, chainScored, mslExpiry, synthExpiry, expirations: rawExpirations, dataSources,
    mslLeapsCompareLine: mslLeaps.compareLine || null,
    synthLeapsUnavailable: synthLeaps.leapsUnavailable || null,
    mslLeapsUnavailable: mslLeaps.leapsUnavailable || null,
    synthLeapsCompareLine: synthLeaps.compareLine || null,
    mslLeapsCompareWhy: mslLeaps.whyLines || [],
    synthLeapsCompareWhy: synthLeaps.whyLines || [],
    ccChainOk: ccLive,
    ccExpiry, ccDte, ccStrike, ccPremium, ccPremPct, ccPerfection, ccDelta,
    put:   { score: putGraded.score, total: putGraded.total, grade: putGraded.grade, badge: putBadge, action: putFold.action, pills: 'og', support, supportKind, c1: put_c1, c2: put_c2, c3: put_c3, c4: put_c4, c5: put_c5, c6: put_c6, c7: put_c7, c8: put_c8 },
    cc:    { score: ccGraded.score, total: ccGraded.total, grade: ccGraded.grade, badge: ccBadge, action: ccFold.action, pills: 'og', resist: cc_c3, perfection: ccPerfection, resistance, resistanceKind, upDayPass: ccUpDay, strikeTooClose: ccTooClose, mrPendingNote: ccFold.mrPendingNote, c1: cc_c1, c2: cc_c2, c3: cc_c3, c4: cc_c4, c5: cc_c5, c6: cc_c6, c7: cc_c7 },
    synth: { score: synthGraded.score, total: synthGraded.total, grade: synthGraded.grade, badge: synthBadge, action: synthFold.action, pills: 'og', chainScored: synthLive, mr: synthCh.mr, netCostPct: synthCh.netCostPct, ivRank: ivRank, ivRankSource: ivRankSource,
             expiry: synthExpiry, leaps: synthCh.leaps, sameStrike: synthCh.sameStrike, liq: synthCh.liq, oiPick: synthCh.oiPick === true, strike: synthCh.strike, dte: synthDte,
             c1: synthCh.c1, c2: synthCh.c2, c3: synthCh.leaps, c4: null, c5: null, c6: null, c7: null },
    msl:   { score: mslGraded.score, total: mslGraded.total, grade: mslGraded.grade, badge: mslBadge, action: mslFold.action, pills: 'og', chainScored: mslLive, weighted: mslGraded.score, t1Pass: mslCh.t1Pass,
             mr: mslCh.mr, callRatio: mslCh.callRatio, netDebitPct: mslCh.netDebitPct, riskRatio: mslCh.riskRatio, riskVsStockPct: null, expiry: mslCh.expiry,
             threeXFail: mslCh.threeXFail, threeXPass: mslCh.threeXPass, target3x: mslCh.target3x, move3xPct: mslCh.move3xPct,
             spreadWidthPct: mslCh.spreadWidthPct, mslBreakeven: mslCh.mslBreakeven, slBreakeven: mslCh.slBreakeven, putCreditPct: mslCh.putCreditPct,
             c3Amber: mslCh.c3Amber, callIeWarn: mslCh.c3Amber,
             c1: mslCh.c1, c2: mslCh.c2, c3: mslCh.c3, c4: null, c5: null, c6: mslCh.c6, c7: mslCh.c7, c8: mslCh.c8, c9: null, c10: mslCh.c10, c11: mslCh.c11 },
  };

  const ccPriced = ccStrike != null || ccPremium != null || cc_c3 != null;
  if ((ccPriced || synthLive || mslLive) && env && env.DB) {
    const partial = {};
    if (ccPriced) {
      partial.cc = result.cc;
      partial.ccValid = true;
      partial.ccExpiry = result.ccExpiry;
      partial.ccDte = result.ccDte;
      partial.ccStrike = result.ccStrike;
      partial.ccPremium = result.ccPremium;
      partial.ccPremPct = result.ccPremPct;
    }
    if (synthLive) {
      partial.synth = result.synth;
      partial.synthValid = true;
      partial.synthExpiry = result.synthExpiry;
      partial.leapsExpiry = result.synthExpiry;
    }
    if (mslLive) {
      partial.msl = result.msl;
      partial.mslValid = true;
      partial.mslExpiry = result.mslExpiry;
      partial.leapsExpiry = result.mslExpiry;
    }
    if (result.ivRank != null) {
      partial.ivRank = result.ivRank;
      partial.ivRankSource = result.ivRankSource;
      partial.ivSamples = result.ivSamples;
    }
    if (synthLive && mslLive) partial.chainScored = true;
    const snap = pickScoreCacheSnapshot(result);
    if (snap) partial.snapshot = snap;
    await writeScoreCache(env, ticker, partial);
  }
  if (Number.isFinite(result.price) && env && env.DB) {
    const snapOnly = pickScoreCacheSnapshot(result);
    if (snapOnly) await writeScoreCache(env, ticker, { snapshot: snapOnly });
  }
  if ((!ccLive || !synthLive || !mslLive) && env && env.DB) {
    const cached = await readScoreCache(env, ticker);
    if (cached) result = backfillFromScoreCache(result, cached, mrRecord || meanRev);
  }
  if (env.SCORES_INVOCATION_BUDGET) {
    if (shouldPreferScoreCache(env.SCORES_INVOCATION_BUDGET)
      || (expirationsFetchErr && isSubrequestLimitError(expirationsFetchErr))) {
      result._scoresBudgetExhausted = true;
    }
  }
  return result;
}

// POST /api/scores — accepts { tickers: ["TSLA","NVDA"] }
// Enforces tier-based ticker restrictions
// Fully seed one ticker's IV history in a single request (bounded to ~52 historical calls for THIS
// ticker — safe subrequest budget), then return its true IV Rank. Called automatically by the client
// in the background for each unseeded ticker, so users never wait through manual refreshes.
const IV_SEED_VER = 'ivseed-7-ivvalues'; // bump on each worker deploy to confirm the live build
async function handleIvSeed(req, env) {
  const authCheck = await requireAuth(req, env);
  if (authCheck.error) return authCheck.error;
  await initDB(env.DB);
  const url = new URL(req.url);
  let ticker = (url.searchParams.get('ticker') || '').trim().toUpperCase();
  if (!ticker) { try { const b = await req.json(); ticker = ((b && b.ticker) || '').trim().toUpperCase(); } catch (e) {} }
  if (!ticker) return json({ error: 'ticker required' }, 400);
  let debug = null;
  try {
    // Debug probe FIRST — so it survives even if a later step throws (then the catch still returns it).
    if (url.searchParams.get('debug')) {
      const probeDate = ivSampleDates()[0];
      const purl = 'https://api.marketdata.app/v1/options/chain/' + ticker + '/?date=' + probeDate + '&dte=30&side=put&token=' + env.MD_TOKEN;
      let d = { probeDate };
      try {
        const rr = await fetch(purl);
        d.status = rr.status;
        const txt = await rr.text();
        d.snippet = txt.slice(0, 180);
        let jj = null; try { jj = JSON.parse(txt); } catch (e2) {}
        if (jj) {
          d.keys = Object.keys(jj); d.s = jj.s; d.ivLen = jj.iv ? jj.iv.length : null;
          d.upType = Array.isArray(jj.underlyingPrice) ? ('array[' + jj.underlyingPrice.length + ']') : (typeof jj.underlyingPrice);
          d.atmProbe = atmIvFromChain(jj, null);
          // Are the historical IV/greek VALUES actually populated, or just empty slots?
          const mid = jj.iv ? Math.floor(jj.iv.length / 2) : 0;
          d.ivSample = jj.iv ? jj.iv.slice(mid, mid + 5) : null;
          d.deltaSample = jj.delta ? jj.delta.slice(mid, mid + 5) : null;
          d.upSample = jj.underlyingPrice ? jj.underlyingPrice.slice(0, 2) : null;
          d.strikeSample = jj.strike ? jj.strike.slice(mid, mid + 5) : null;
          d.ivNonNull = jj.iv ? jj.iv.filter(v => v != null && !isNaN(v) && v > 0).length : 0;
        }
      } catch (e2) { d.status = 'fetch-error'; d.err = e2.message; }
      debug = d;
    }
    // Today's ~30-day ATM IV from a near-dated put chain (the point we rank within the 52-week window).
    const expData = await cachedFetch('https://api.marketdata.app/v1/options/expirations/' + ticker + '/?token=' + env.MD_TOKEN).catch(() => ({ expirations: [] }));
    const expirations = expData.expirations || [];
    // IV sampling only — not a scored trade expiry. Graded CSP/CC stays on 30–45.
    const bestExpiry = findBestExpiry(expirations, 30, 45) || findBestExpiry(expirations, 25, 60);
    let todayAtmIv = null;
    if (bestExpiry) {
      const putChain = await cachedFetch('https://api.marketdata.app/v1/options/chain/' + ticker + '/?expiration=' + bestExpiry + '&side=put&token=' + env.MD_TOKEN).catch(() => null);
      todayAtmIv = atmIvFromChain(putChain, null);
    }
    if (debug) { debug.bestExpiry = bestExpiry; debug.todayAtmIv = todayAtmIv; }
    await backfillIvHistory(env, ticker, 52); // full year in one shot
    const st = await ivRankState(env, ticker, todayAtmIv);
    return json({ ticker, ver: IV_SEED_VER, ivRank: st.rank, ivRankSource: st.source, ivSamples: st.samples, debug });
  } catch (e) {
    return json({ ticker, ver: IV_SEED_VER, error: e.message, ivRankSource: 'proxy', ivSamples: 0, debug });
  }
}

// ── IA-Mean-Reversion — per-user TradingView webhooks + manual readings ──
// TradingView can't send a JWT. A personal users.mr_token scopes writes to that
// member; the optional MR_TOKEN secret still writes the global mr_signals table.
const MR_WEBHOOK_URL = 'https://marketwatchpro.mattdavis-7f2.workers.dev/api/mr';

function _mrToken(env) {
  const t = env && typeof env.MR_TOKEN === 'string' ? env.MR_TOKEN.trim() : '';
  return t || null;
}
function _normTicker(t) { return String(t || '').trim().toUpperCase().split(':').pop(); } // "NASDAQ:KWEB" → "KWEB"

function generateMrToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
  return hex;
}

function mrSetupResponse(token) {
  return {
    token,
    webhookUrl: MR_WEBHOOK_URL,
    samplePayload: {
      token,
      ticker: '{{ticker}}',
      interval: '{{interval}}',
      mr: '{{plot_0}}',
    },
  };
}

// Personal token first, then the shared secret. No token and no secret → 503
// (the webhook was never configured). A token that matches neither → 403.
async function resolveMrScope(env, presented, opts) {
  const token = typeof presented === 'string' ? presented.trim() : '';
  const init = !opts || opts.init !== false;
  if (token && env && env.DB) {
    try {
      if (init) await initDB(env.DB);
      const user = await env.DB.prepare('SELECT id FROM users WHERE mr_token = ?').bind(token).first();
      if (user && user.id) return { scope: 'user', userId: user.id };
    } catch (e) { /* fall through to the shared secret */ }
  }
  const globalTok = _mrToken(env);
  if (globalTok && token === globalTok) return { scope: 'global' };
  if (!globalTok && !token) return { error: json({ error: 'MR webhook is not configured' }, 503) };
  return { error: json({ error: 'bad token' }, 403) };
}

// Any finite number is stored. ±2 only decides buy / sell / neutral.
function resolveMrSignal(body) {
  if (body && typeof body.mr === 'string' && body.mr.includes('{{')) {
    return { error: 'Invalid mr value (unexpanded placeholder)', status: 400 };
  }
  const mrVal = finiteMr(body && body.mr);
  const sig0 = String((body && body.signal) || '').toLowerCase();
  if ((body && body.clear === true) || sig0 === 'clear' || sig0 === 'none' || sig0 === 'reset') {
    return { clear: true };
  }
  let signal = (sig0 === 'buy' || sig0 === 'sell') ? sig0 : '';
  if (!signal) {
    const s = ((body && (body.signal || body.action || body.alert)) || '').toString().toLowerCase();
    if (s.includes('buy') || s.includes('oversold') || s.includes('long')) signal = 'buy';
    else if (s.includes('sell') || s.includes('overbought') || s.includes('short')) signal = 'sell';
  }
  if (!signal) {
    if (mrVal == null) return { error: 'mr value or buy/sell signal required', status: 400 };
    signal = mrVal <= -2 ? 'buy' : (mrVal >= 2 ? 'sell' : 'neutral');
  }
  return { signal, mrVal };
}

// TradingView {{interval}} is minutes ("240") or a label ("4h"). Unknown intervals bucket to 1 minute
// so a retry burst still collapses, and a later alert in the next minute is a new bar.
export function mrIntervalMs(interval) {
  const s = String(interval || '').trim().toLowerCase();
  if (!s) return 0;
  if (s === '4h' || s === '240' || s === '240m') return 4 * 3600000;
  if (s === '1h' || s === '60' || s === '60m') return 3600000;
  if (s === '12h') return 12 * 3600000;
  if (s === '1d' || s === 'd' || s === '1day') return 86400000;
  const m = s.match(/^(\d+)\s*(m|min|h|hr|d)?$/);
  if (!m) return 0;
  const n = Number(m[1]);
  const u = m[2] || 'm';
  if (u === 'h' || u === 'hr') return n * 3600000;
  if (u === 'd') return n * 86400000;
  return n * 60000;
}

// Bar identity for idempotent webhook writes. An explicit time/bar wins; otherwise the open
// of the interval bucket that contains nowMs. Retries of the same bar share this key.
export function mrBarKey(interval, nowMs, explicit) {
  if (explicit != null && explicit !== '' && !String(explicit).includes('{{')) {
    const n = Number(explicit);
    if (Number.isFinite(n) && n > 1e11) return Math.floor(n);
    if (Number.isFinite(n) && n > 1e9 && n < 1e11) return Math.floor(n * 1000);
  }
  const dur = mrIntervalMs(interval) || 60000;
  const t = nowMs == null ? Date.now() : nowMs;
  return Math.floor(t / dur) * dur;
}

function mrExplicitBar(body) {
  if (!body) return null;
  const raw = body.bar != null ? body.bar : (body.time != null ? body.time : body.timenow);
  if (raw == null || raw === '' || String(raw).includes('{{')) return null;
  return raw;
}

function sameMrDelivery(existing, barKey, mrVal, signal) {
  if (!existing || existing.bar_key == null || barKey == null) return false;
  if (Number(existing.bar_key) !== Number(barKey)) return false;
  if ((existing.signal || null) !== (signal || null)) return false;
  const a = finiteMr(existing.mr_value);
  const b = finiteMr(mrVal);
  if (a == null && b == null) return true;
  return a != null && b != null && a === b;
}

function olderMrBar(existing, barKey) {
  if (!existing || existing.bar_key == null || barKey == null) return false;
  return Number(existing.bar_key) > Number(barKey);
}

// D1 write only. No market-data calls and no rescoring. Same ticker+interval+bar is a no-op,
// and a stale retry of an older bar does not replace a newer one.
async function persistMrDelivery(env, scope, ticker, resolved, interval, barKey) {
  if (!env || !env.DB) return;
  await initDB(env.DB);
  if (resolved.clear) {
    if (scope.scope === 'user') {
      await env.DB.prepare("DELETE FROM user_mr_signals WHERE user_id = ? AND ticker = ?").bind(scope.userId, ticker).run();
    } else {
      await env.DB.prepare("DELETE FROM mr_signals WHERE ticker = ?").bind(ticker).run();
    }
    return;
  }
  if (scope.scope === 'user') {
    const existing = await env.DB.prepare(
      "SELECT signal, mr_value, bar_key, source FROM user_mr_signals WHERE user_id = ? AND ticker = ?"
    ).bind(scope.userId, ticker).first();
    if (sameMrDelivery(existing, barKey, resolved.mrVal, resolved.signal)) return;
    if (olderMrBar(existing, barKey)) return;
    await env.DB.prepare(
      "INSERT OR REPLACE INTO user_mr_signals (user_id, ticker, signal, mr_value, interval, source, updated_at, bar_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    ).bind(scope.userId, ticker, resolved.signal, resolved.mrVal, interval, 'webhook', Date.now(), barKey).run();
  } else {
    const existing = await env.DB.prepare(
      "SELECT signal, mr_value, bar_key FROM mr_signals WHERE ticker = ?"
    ).bind(ticker).first();
    if (sameMrDelivery(existing, barKey, resolved.mrVal, resolved.signal)) return;
    if (olderMrBar(existing, barKey)) return;
    await env.DB.prepare(
      "INSERT OR REPLACE INTO mr_signals (ticker, signal, mr_value, interval, updated_at, bar_key) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(ticker, resolved.signal, resolved.mrVal, interval, Date.now(), barKey).run();
  }
}

// Start the write now. With ctx.waitUntil the response does not wait for it.
// Without ctx (unit tests, local) the caller awaits the same promise.
function scheduleMrWrite(ctx, work) {
  const pending = Promise.resolve().then(work);
  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(pending.catch((err) => {
      console.error('MR webhook write failed:', err && err.message ? err.message : err);
    }));
    return null;
  }
  return pending;
}

async function handleMrWebhook(req, env, url, ctx) {
  // GET: token-gated read. POST: TradingView posts the alert Message as JSON.
  if (req.method === 'GET') {
    const scope = await resolveMrScope(env, url.searchParams.get('token') || '');
    if (scope.error) return scope.error;
    await initDB(env.DB);
    const one = url.searchParams.get('ticker');
    if (scope.scope === 'user') {
      if (one) {
        const row = await env.DB.prepare(
          "SELECT ticker, signal, mr_value, interval, source, updated_at, bar_key FROM user_mr_signals WHERE user_id = ? AND ticker = ?"
        ).bind(scope.userId, _normTicker(one)).first();
        return json({ signal: row || null });
      }
      const rows = await env.DB.prepare(
        "SELECT ticker, signal, mr_value, interval, source, updated_at, bar_key FROM user_mr_signals WHERE user_id = ? ORDER BY updated_at DESC"
      ).bind(scope.userId).all();
      return json({ signals: (rows && rows.results) || [] });
    }
    if (one) {
      const row = await env.DB.prepare("SELECT ticker, signal, mr_value, interval, updated_at, bar_key FROM mr_signals WHERE ticker = ?").bind(_normTicker(one)).first();
      return json({ signal: row || null });
    }
    const rows = await env.DB.prepare("SELECT ticker, signal, mr_value, interval, updated_at, bar_key FROM mr_signals ORDER BY updated_at DESC").all();
    return json({ signals: (rows && rows.results) || [] });
  }

  // TradingView drops the webhook after ~3 seconds. Validate the token and the body,
  // answer 200, and do the D1 write in ctx.waitUntil. Nothing here calls MarketData or rescores.
  let body = {};
  try { body = await req.json(); }
  catch (e) { return json({ error: 'body must be JSON' }, 400); }
  const presented = body.token || (url && url.searchParams.get('token')) || '';
  const scope = await resolveMrScope(env, String(presented), { init: false });
  if (scope.error) return scope.error;

  const resolved = resolveMrSignal(body);
  if (resolved.error) return json({ error: resolved.error }, resolved.status || 400);
  const ticker = _normTicker(body.ticker);
  if (!ticker || !/^[A-Z0-9.\-]{1,15}$/.test(ticker)) return json({ error: 'ticker required' }, 400);
  const interval = String(body.interval || body.timeframe || '').slice(0, 16) || null;
  const barKey = mrBarKey(interval, Date.now(), mrExplicitBar(body));
  const pending = scheduleMrWrite(ctx, () => persistMrDelivery(env, scope, ticker, resolved, interval, barKey));
  if (pending) await pending;
  if (resolved.clear) return json({ ok: true, ticker, cleared: true });
  return json({ ok: true, ticker, signal: resolved.signal, mr: resolved.mrVal, interval });
}

async function ensureMrToken(env, user) {
  const existing = user && user.mr_token ? String(user.mr_token).trim() : '';
  if (existing) return existing;
  const token = generateMrToken();
  await env.DB.prepare('UPDATE users SET mr_token = ? WHERE id = ?').bind(token, user.id).run();
  user.mr_token = token;
  return token;
}

async function handleMrToken(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;
  await initDB(env.DB);
  const token = await ensureMrToken(env, auth.user);
  return json(mrSetupResponse(token));
}

async function handleMrTokenRegenerate(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;
  await initDB(env.DB);
  const token = generateMrToken();
  await env.DB.prepare('UPDATE users SET mr_token = ? WHERE id = ?').bind(token, auth.user.id).run();
  auth.user.mr_token = token;
  return json(mrSetupResponse(token));
}

async function handleMrUserSignals(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;
  await initDB(env.DB);
  // Same merge the dashboard uses: a manual or personal webhook row wins, and the
  // global mr_signals feed fills any ticker this user has not overridden.
  const map = await loadMrMap(env, auth.user.id);
  const url = new URL(req.url);
  const oneTicker = url.searchParams.get('ticker');
  if (oneTicker) {
    const tk = _normTicker(oneTicker);
    const r = map[tk];
    if (!r) return json({ signal: null });
    return json({
      signal: {
        ticker: tk,
        signal: r.signal,
        mr_value: r.value,
        interval: r.interval,
        source: r.source || 'webhook',
        updated_at: r.updatedAt,
        bar_key: r.barKey != null ? r.barKey : null,
      },
    });
  }
  const signals = Object.keys(map).sort().map((ticker) => {
    const r = map[ticker];
    return {
      ticker,
      signal: r.signal,
      mr_value: r.value,
      interval: r.interval,
      source: r.source || 'webhook',
      updated_at: r.updatedAt,
      bar_key: r.barKey != null ? r.barKey : null,
    };
  });
  return json({ signals });
}

async function handleMrIaCalibrate(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;
  const now = Math.floor(Date.now() / 1000);
  const decision = accessDecision(auth.user, now);
  if (!decision.ok || !decision.admin) return json({ error: 'Admin only' }, 403);
  const url = new URL(req.url);
  const param = url.searchParams.get('tickers');
  const tickers = param
    ? param.split(',').map((t) => t.trim()).filter(Boolean)
    : MR_IA_CALIB_TICKERS;
  const mrMap = await loadMrMap(env, auth.user.id);
  const report = await runIaMrCalibration({
    tickers,
    mrMap,
    env,
    getJson: async (u) => {
      const res = await fetch(u);
      if (!res.ok) throw new Error('HTTP ' + res.status);
      return res.json();
    },
  });
  return json(report);
}

async function handleMrManual(req, env) {
  const auth = await requireAuth(req, env);
  if (auth.error) return auth.error;
  let body = {};
  try { body = await req.json(); } catch (e) { return json({ error: 'body must be JSON' }, 400); }
  const ticker = _normTicker(body.ticker);
  if (!ticker || !/^[A-Z0-9.\-]{1,15}$/.test(ticker)) return json({ error: 'ticker required' }, 400);
  await initDB(env.DB);
  if (body.clear === true) {
    await env.DB.prepare("DELETE FROM user_mr_signals WHERE user_id = ? AND ticker = ?").bind(auth.user.id, ticker).run();
    return json({ ok: true, ticker, cleared: true });
  }
  const mrVal = finiteMr(body.mr);
  if (mrVal == null || mrVal < -20 || mrVal > 20) {
    return json({ error: 'mr must be a finite number between -20 and 20' }, 400);
  }
  const signal = mrVal <= -2 ? 'buy' : (mrVal >= 2 ? 'sell' : 'neutral');
  const interval = String(body.interval || '4h').slice(0, 16) || '4h';
  const updatedAt = Date.now();
  await env.DB.prepare(
    "INSERT OR REPLACE INTO user_mr_signals (user_id, ticker, signal, mr_value, interval, source, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).bind(auth.user.id, ticker, signal, mrVal, interval, 'manual', updatedAt).run();
  return json({
    ok: true, ticker, signal, mr: mrVal, mr_value: mrVal, interval,
    source: 'manual', updated_at: updatedAt, updatedAt,
  });
}

function mrRecordFromRow(r, sourceFallback) {
  return {
    ticker: String(r.ticker || '').toUpperCase(),
    signal: r.signal || null,
    value: finiteMr(r.mr_value),
    interval: r.interval || null,
    source: r.source || sourceFallback || 'webhook',
    updatedAt: r.updated_at != null ? r.updated_at : null,
    barKey: r.bar_key != null ? r.bar_key : null,
  };
}

// User rows win. Global mr_signals fills a ticker only when this user has no row.
async function loadMrMap(env, userId) {
  const map = {};
  if (!env || !env.DB) return map;
  try {
    const userRows = await env.DB.prepare(
      "SELECT ticker, signal, mr_value, interval, source, updated_at, bar_key FROM user_mr_signals WHERE user_id = ?"
    ).bind(userId).all();
    for (const r of ((userRows && userRows.results) || [])) {
      map[String(r.ticker).toUpperCase()] = mrRecordFromRow(r);
    }
  } catch (e) { /* per-user table is best-effort */ }
  try {
    const globalRows = await env.DB.prepare(
      "SELECT ticker, signal, mr_value, interval, updated_at, bar_key FROM mr_signals"
    ).all();
    for (const r of ((globalRows && globalRows.results) || [])) {
      const tk = String(r.ticker).toUpperCase();
      if (!map[tk]) map[tk] = mrRecordFromRow(r, 'webhook');
    }
  } catch (e) { /* global feed is best-effort */ }
  return map;
}

// ── User position blobs (MSL / collar trackers) ─────────────────────────────

export const POSITIONS_MAX_BYTES = 200 * 1024;
const POSITION_KINDS = new Set(['msl', 'collar']);

export function positionEntryUpdatedAt(entry) {
  if (!entry || typeof entry !== 'object') return 0;
  if (entry.updatedAt != null && isFinite(Number(entry.updatedAt))) return Number(entry.updatedAt);
  if (entry.lastChecked != null && isFinite(Number(entry.lastChecked))) return Number(entry.lastChecked);
  const id = String(entry.id || '');
  const m = id.match(/-(\d{10,})$/);
  if (m) return Number(m[1]);
  return 0;
}

/** Merge by position id; keep the entry with the newest updatedAt / lastChecked. */
export function mergeUserPositions(serverArr, localArr) {
  const byId = new Map();
  const apply = (arr) => {
    if (!Array.isArray(arr)) return;
    for (const e of arr) {
      if (!e || typeof e !== 'object' || !e.id) continue;
      const prev = byId.get(e.id);
      if (!prev || positionEntryUpdatedAt(e) >= positionEntryUpdatedAt(prev)) byId.set(e.id, e);
    }
  };
  apply(serverArr);
  apply(localArr);
  return Array.from(byId.values());
}

export function validatePositionsBlob(data) {
  if (!Array.isArray(data)) return { ok: false, error: 'data must be a JSON array' };
  for (let i = 0; i < data.length; i++) {
    const e = data[i];
    if (!e || typeof e !== 'object' || !e.id) return { ok: false, error: 'each entry needs an id' };
  }
  const raw = JSON.stringify(data);
  if (new TextEncoder().encode(raw).length > POSITIONS_MAX_BYTES) {
    return { ok: false, error: 'payload too large (max 200 KB)' };
  }
  return { ok: true, data };
}

// ── MSL Adjust roll math (Laura OG adjustment rules) ──────────────────────────

export function mslPriceConfluence(price, sma200, support) {
  if (price == null || !isFinite(Number(price))) return false;
  const p = Number(price);
  if (sma200 != null && isFinite(Number(sma200)) && p <= Number(sma200)) return true;
  if (support != null && isFinite(Number(support)) && p <= Number(support)) return true;
  return false;
}

/** Roll window OPEN only on MR ≤ −2 or buy-divergence confirmed; SMA/support is confluence context only. */
export function mslRollWindowState({ mr, buyDivConfirmed, price, sma200, support, shortStrike }) {
  const hasMR = mr != null && isFinite(Number(mr));
  const mrVal = hasMR ? Number(mr) : null;
  const mrDeep = hasMR && mrVal <= -2;
  const mrClose = hasMR && mrVal <= -1.5 && mrVal > -2;
  const confluence = mslPriceConfluence(price, sma200, support);
  const open = mrDeep || !!buyDivConfirmed;
  const shortPutITM = (shortStrike != null && isFinite(Number(shortStrike)) && price != null && isFinite(Number(price)))
    ? Number(price) <= Number(shortStrike) : false;
  let cls = 'wait';
  let shortLabel = 'WAIT';
  let label = 'Watching — roll window opens at MR ≤ −2 or with buy-divergence confirmed';
  if (open) {
    cls = 'open';
    shortLabel = 'OPEN';
    label = buyDivConfirmed && !mrDeep
      ? 'Roll window OPEN — buy divergence confirmed on your chart'
      : 'Roll window OPEN — MR ≤ −2 (4H IA-Mean-Reversion)';
  } else if (mrClose) {
    cls = 'close';
    shortLabel = '−1.5 to −2';
    label = 'MR in the −1.5 to −2 zone — close, not an automatic roll. Confirm support or buy divergence before rolling.';
  } else if (shortPutITM) {
    cls = 'risk';
    shortLabel = 'UNDER';
    label = 'Underwater — price at/below your short put';
  } else if (!hasMR) {
    cls = 'na';
    shortLabel = '—';
    label = 'MR unknown — set in TV MR Setup';
  }
  return { cls, shortLabel, label, mrDeep, mrClose, confluence, open, hasMR };
}

export { mslAdjustRuleThresholds, pickMslRollStar } from './msl-roll-pricing.mjs';

export function mslQuoteUsable(bid, ask, mid) {
  const b = Number(bid);
  const a = Number(ask);
  const m = Number(mid);
  return isFinite(b) && isFinite(a) && b > 0 && a > 0 && isFinite(m) && m > 0;
}

/** Conservative call vertical roll: buy new at ask, sell old at bid. Positive = debit, negative = credit. */
export function mslCallRollConservative(newAsk, oldBid) {
  return Number(newAsk) - Number(oldBid);
}

/** Conservative put vertical roll: sell old long at bid, buy new long at ask. Positive = credit. */
export function mslPutRollConservative(oldBid, newAsk) {
  return Number(oldBid) - Number(newAsk);
}


async function handlePositionsGet(req, env) {
  const authCheck = await requireAuth(req, env);
  if (authCheck.error) return authCheck.error;
  await initDB(env.DB);
  const url = new URL(req.url);
  const kind = String(url.searchParams.get('kind') || '').toLowerCase();
  if (!POSITION_KINDS.has(kind)) return json({ error: 'kind must be msl or collar' }, 400);
  const row = await env.DB.prepare(
    'SELECT data, updated_at FROM user_positions WHERE user_id = ? AND kind = ?'
  ).bind(authCheck.user.id, kind).first();
  let data = [];
  if (row && row.data) {
    try {
      const parsed = JSON.parse(row.data);
      if (Array.isArray(parsed)) data = parsed;
    } catch (e) { /* keep [] */ }
  }
  return json({ kind, data, updated_at: row ? row.updated_at : null });
}

async function handlePositionsPut(req, env) {
  const authCheck = await requireAuth(req, env);
  if (authCheck.error) return authCheck.error;
  let body = {};
  try { body = await req.json(); } catch (e) { return json({ error: 'body must be JSON' }, 400); }
  const kind = String(body.kind || '').toLowerCase();
  if (!POSITION_KINDS.has(kind)) return json({ error: 'kind must be msl or collar' }, 400);
  const val = validatePositionsBlob(body.data);
  if (!val.ok) return json({ error: val.error }, 400);
  await initDB(env.DB);
  const updatedAt = Date.now();
  const dataText = JSON.stringify(val.data);
  await env.DB.prepare(
    'INSERT INTO user_positions (user_id, kind, data, updated_at) VALUES (?, ?, ?, ?) ' +
    'ON CONFLICT(user_id, kind) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at'
  ).bind(authCheck.user.id, kind, dataText, updatedAt).run();
  return json({ ok: true, kind, updated_at: updatedAt });
}

/** Score a bounded ticker list for one /api/scores invocation (subrequest budget). */
export async function scoreWatchlistTickersForApi(env, tickers, mrMap, options = {}) {
  const {
    userId = null,
    openMrDisplayOn = false,
    openMrCaptureBudget = null,
    scoreNow = Date.now(),
  } = options;
  const budget = createScoresInvocationBudget();
  const scoringEnv = attachScoresBudgetToEnv(env, budget);
  let mrOpenGetJson;
  if (openMrDisplayOn) {
    mrOpenGetJson = async (url) => {
      budgetSpend(budget, 'fetch', 1);
      return sharedCachedFetch(url);
    };
  }

  const results = await mapLimit(tickers, 2, async (t) => {
    const mr = mrMap[t] || null;
    if (shouldPreferScoreCache(budget)) {
      const recovered = await recoverScoreFromCache(
        t, env, mr, 'Subrequest budget — serving cached snapshot',
      );
      if (recovered) return recovered;
    }
    try {
      let row = await withScoreTimeout(scoreTicker(t, scoringEnv, mr), t);
      if (openMrDisplayOn && userId) {
        row = await attachOpenMrToScore(
          scoringEnv, userId, t, row, mr, mrOpenGetJson, scoreNow, openMrCaptureBudget,
        );
      }
      if (needsSubrequestCacheFallback(row, budget, null)) {
        const recovered = await recoverScoreFromCache(
          t,
          env,
          mr,
          'Live refresh failed: Too many subrequests by single Worker invocation',
        );
        if (recovered) return recovered;
        row = stripMisleadingLeapsUnavailable(row);
      }
      return row;
    } catch (e) {
      const msg = e && e.message ? e.message : String(e);
      const recovered = await recoverScoreFromCache(t, env, mr, msg);
      if (recovered) return recovered;
      if (isSubrequestLimitError(msg)) {
        return stripMisleadingLeapsUnavailable({
          ticker: t,
          error: msg,
          scoreFailureReason: msg,
        });
      }
      return { ticker: t, error: msg, scoreFailureReason: msg };
    }
  });
  return { results, budget };
}

async function handleScores(req, env) {
  const authCheck = await requireAuth(req, env);
  if (authCheck.error) return authCheck.error;

  await initDB(env.DB);
  const user = await env.DB.prepare('SELECT tier, email FROM users WHERE id = ?').bind(authCheck.payload.sub).first();
  const userTier = (user && ADMIN_EMAILS.includes((user.email||'').toLowerCase())) ? 'trader' : ((user && user.tier) || 'trial');
  const tierConfig = TIER_LIMITS[userTier] || TIER_LIMITS.trial;

  const { tickers } = await req.json();
  if (!Array.isArray(tickers) || tickers.length === 0) return json({ error: 'tickers array required' }, 400);

  // Enforce ticker limits based on tier
  let allowedTickers;
  if (userTier === 'trader') {
    // Trader: the 9 IA names + custom, capped at maxTotal (23)
    allowedTickers = tickers.slice(0, tierConfig.maxTotal).map(t => t.toUpperCase());
  } else {
    // IA Edition / Trial: only IA11 tickers allowed
    allowedTickers = tickers.map(t => t.toUpperCase()).filter(t => IA11_TICKERS.includes(t));
  }

  if (allowedTickers.length === 0) return json({ error: 'No permitted tickers for your plan', tier: userTier }, 403);

  const { toScore, retry } = partitionScoresRequest(allowedTickers, SCORES_MAX_TICKERS_PER_REQUEST);

  const mrMap = await loadMrMap(env, authCheck.user.id);
  const openMrDisplayOn = isOpenMrDisplayEnabled(env);
  const openMrCaptureBudget = openMrDisplayOn ? createOpenMrCaptureBudget() : null;

  const { results: scored } = await scoreWatchlistTickersForApi(env, toScore, mrMap, {
    userId: authCheck.user.id,
    openMrDisplayOn,
    openMrCaptureBudget,
    scoreNow: Date.now(),
  });

  return json({ scores: [...scored, ...retry], tier: userTier, allowedTickers });
}

// ── Main fetch handler (ES Modules format) ────────────────────────────────────

async function cronLoadQuote(ticker, env) {
  return loadQuote(ticker, env, {
    getJson: async (u) => {
      const r = await fetch(u);
      if (!r.ok) throw new Error('quote fetch failed');
      return r.json();
    },
  });
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runHoldingAlertCron(env, {
      isOptionsMarketHoursCT,
      loadQuote: cronLoadQuote,
      loadMrMap,
      initDB,
    }));
    ctx.waitUntil((async () => {
      try {
        await runIaMrCalibrationCron(env, {
          getJson: async (u) => {
            const r = await fetch(u);
            if (!r.ok) throw new Error('HTTP ' + r.status);
            return r.json();
          },
        });
      } catch (e) {
        console.error('MR IA calibration cron failed:', e && e.message ? e.message : e);
      }
    })());
  },
  async fetch(request, env, ctx) {
    try {
      bindCors(request, env);
      const url = new URL(request.url);

      if (request.method === 'OPTIONS') {
        if (!responseCors['Access-Control-Allow-Origin']) {
          return new Response(null, { status: 403, headers: responseCors });
        }
        return new Response(null, { status: 204, headers: responseCors });
      }

      if (url.pathname === '/auth/signup' && request.method === 'POST') return await handleSignup(request, env);
      if (url.pathname === '/auth/login'  && request.method === 'POST') return await handleLogin(request, env);
      if (url.pathname === '/auth/verify' && request.method === 'POST') return await handleVerify(request, env);

      if (url.pathname === '/stripe/checkout' && request.method === 'POST') return await handleCheckout(request, env);
      if (url.pathname === '/stripe/portal'   && request.method === 'POST') return await handlePortal(request, env);
      if (url.pathname === '/stripe/webhook'  && request.method === 'POST') return await handleWebhook(request, env);

      if (url.pathname === '/api/scores' && request.method === 'POST') return await handleScores(request, env);

      if (url.pathname === '/api/positions' && request.method === 'GET') return await handlePositionsGet(request, env);
      if (url.pathname === '/api/positions' && request.method === 'PUT') return await handlePositionsPut(request, env);

      if (url.pathname === '/api/brokerage/status' && request.method === 'GET') {
        return await handleBrokerageStatus(env, responseCors);
      }
      if (url.pathname === '/api/brokerage/connect' && request.method === 'POST') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleBrokerageConnect(request, env, authCheck, responseCors, safeReturnUrl);
      }
      if (url.pathname === '/api/brokerage/accounts' && request.method === 'GET') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleBrokerageAccounts(env, authCheck, responseCors);
      }
      if (url.pathname === '/api/brokerage/holdings' && request.method === 'GET') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleBrokerageHoldings(request, env, authCheck, responseCors);
      }
      if (url.pathname === '/api/brokerage/connection' && request.method === 'DELETE') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleBrokerageDisconnect(env, authCheck, responseCors);
      }
      if (url.pathname === '/api/holding-alerts' && request.method === 'GET') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingAlertsList(env, authCheck, responseCors);
      }
      if (url.pathname === '/api/holding-alerts' && request.method === 'POST') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingAlertsCreate(request, env, authCheck, responseCors);
      }
      if (url.pathname.startsWith('/api/holding-alerts/') && request.method === 'PUT') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        const alertId = url.pathname.slice('/api/holding-alerts/'.length);
        if (!alertId || alertId.includes('/')) return json({ error: 'Not found' }, 404);
        return await handleHoldingAlertsUpdate(request, env, authCheck, responseCors, alertId);
      }
      if (url.pathname.startsWith('/api/holding-alerts/') && request.method === 'DELETE') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        const alertId = url.pathname.slice('/api/holding-alerts/'.length);
        if (!alertId || alertId.includes('/')) return json({ error: 'Not found' }, 404);
        return await handleHoldingAlertsDelete(env, authCheck, responseCors, alertId);
      }
      if (url.pathname === '/api/holding-alerts/events/read' && request.method === 'POST') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingAlertEventsMarkRead(request, env, authCheck, responseCors);
      }
      if (url.pathname === '/api/holding-roll-evaluate' && request.method === 'POST') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingRollEvaluate(env, authCheck, responseCors, {
          isOptionsMarketHoursCT,
          loadMrMap,
          initDB,
        });
      }
      if (url.pathname === '/api/holding-groups' && request.method === 'GET') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingGroupsList(env, authCheck, responseCors);
      }
      if (url.pathname === '/api/holding-groups' && request.method === 'POST') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingGroupsSave(request, env, authCheck, responseCors);
      }
      if (url.pathname === '/api/holding-groups' && request.method === 'DELETE') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleHoldingGroupsDelete(env, authCheck, responseCors);
      }

      if (url.pathname === '/api/alerts/sms/inbound' && request.method === 'POST') {
        return await handleSmsInbound(request, env, responseCors);
      }
      if (url.pathname === '/api/alerts/sms' && request.method === 'GET') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleSmsAlertsGet(env, authCheck, responseCors);
      }
      if (url.pathname === '/api/alerts/sms' && request.method === 'PUT') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleSmsAlertsPut(request, env, authCheck, responseCors);
      }
      if (url.pathname === '/api/alerts/sms' && request.method === 'POST') {
        const authCheck = await requireAuth(request, env);
        if (authCheck.error) return authCheck.error;
        return await handleSmsAlertsSend(request, env, authCheck, responseCors);
      }

      if (url.pathname === '/api/mr/token' && request.method === 'GET') return await handleMrToken(request, env);
      if (url.pathname === '/api/mr/token/regenerate' && request.method === 'POST') return await handleMrTokenRegenerate(request, env);
      if (url.pathname === '/api/mr/user' && request.method === 'GET') return await handleMrUserSignals(request, env);
      if (url.pathname === '/api/mr/manual' && request.method === 'POST') return await handleMrManual(request, env);
      if (url.pathname === '/api/mr') return await handleMrWebhook(request, env, url, ctx);
      if (url.pathname === '/api/admin/mr-ia-calibrate' && request.method === 'GET') {
        return await handleMrIaCalibrate(request, env);
      }

      if (url.pathname === '/' || url.pathname === '') return await handleProxy(request, env);

      return new Response('Not found', { status: 404, headers: responseCors });
    } catch (err) {
      console.error('Worker error:', err && err.message ? err.message : err);
      return json({ error: 'Internal error' }, 500);
    }
  }
};
