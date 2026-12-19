/**
 * SnapTrade Commercial API signing (HMAC-SHA256) per
 * https://docs.snaptrade.com/docs/request-signatures
 * Uses Web Crypto only — no Node SDK.
 */

const SNAPTRADE_API_BASE = 'https://api.snaptrade.com';

/** Recursively sort object keys for canonical JSON (sort_keys=true semantics). */
export function sortKeysDeep(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  const out = {};
  for (const k of Object.keys(value).sort()) {
    out[k] = sortKeysDeep(value[k]);
  }
  return out;
}

export function canonicalSnapTradeJson(value) {
  return JSON.stringify(sortKeysDeep(value));
}

/**
 * @param {string} path - e.g. "/symbols" (no query)
 * @param {string} query - raw query without leading "?"
 * @param {object|null|undefined} body - request JSON body; null/{} => content null
 */
export function buildSignaturePayload(path, query, body) {
  const content = body == null || (typeof body === 'object' && !Array.isArray(body) && Object.keys(body).length === 0)
    ? null
    : body;
  return { content, path, query };
}

export async function hmacSha256Base64(message, consumerKey) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(consumerKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

export async function computeSnapTradeSignature(path, query, consumerKey, body) {
  const payload = buildSignaturePayload(path, query, body);
  const canonical = canonicalSnapTradeJson(payload);
  return hmacSha256Base64(canonical, consumerKey);
}

export function snapTradeEnabled(env) {
  return !!(env && env.SNAPTRADE_CLIENT_ID && env.SNAPTRADE_CONSUMER_KEY);
}

/**
 * Signed SnapTrade API request.
 * @param {object} opts
 * @param {object} opts.env - Worker env (SNAPTRADE_CLIENT_ID, SNAPTRADE_CONSUMER_KEY)
 * @param {string} opts.method
 * @param {string} opts.path - path only, e.g. "/accounts/all"
 * @param {object} [opts.query] - extra query params (clientId/timestamp added automatically)
 * @param {object} [opts.body] - JSON body for POST/DELETE with body
 * @param {string} [opts.userId]
 * @param {string} [opts.userSecret]
 */
export async function snapTradeRequest(opts) {
  const { env, method, path, body } = opts;
  if (!snapTradeEnabled(env)) throw new Error('SnapTrade is not configured');
  const clientId = env.SNAPTRADE_CLIENT_ID;
  const consumerKey = env.SNAPTRADE_CONSUMER_KEY;
  const timestamp = String(Math.floor(Date.now() / 1000));
  const queryParams = new URLSearchParams();
  queryParams.set('clientId', clientId);
  queryParams.set('timestamp', timestamp);
  const extra = opts.query || {};
  for (const [k, v] of Object.entries(extra)) {
    if (v != null && v !== '') queryParams.set(k, String(v));
  }
  if (opts.userId) queryParams.set('userId', opts.userId);
  if (opts.userSecret) queryParams.set('userSecret', opts.userSecret);
  const query = queryParams.toString();
  const signature = await computeSnapTradeSignature(path, query, consumerKey, body);
  const url = SNAPTRADE_API_BASE + path + '?' + query;
  const init = {
    method: method || 'GET',
    headers: {
      Signature: signature,
      'Content-Type': 'application/json',
    },
  };
  if (body != null && method !== 'GET' && method !== 'HEAD') {
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  let data = null;
  const text = await res.text();
  if (text) {
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
  }
  return { ok: res.ok, status: res.status, data };
}

export { SNAPTRADE_API_BASE };