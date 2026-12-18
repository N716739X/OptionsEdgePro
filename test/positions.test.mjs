import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker, {
  handleSignup,
  mergeUserPositions,
  positionEntryUpdatedAt,
  POSITIONS_MAX_BYTES,
  validatePositionsBlob,
} from '../worker.js';

const PRICES = {
  STRIPE_MONTHLY_PRICE: 'p',
  STRIPE_ANNUAL_PRICE: 'p',
  STRIPE_TRADER_MONTHLY_PRICE: 'p',
  STRIPE_TRADER_ANNUAL_PRICE: 'p',
};

function positionsDb() {
  const users = [];
  const rows = [];
  return {
    users,
    rows,
    prepare(sql) {
      const api = {
        args: [],
        bind(...a) { this.args = a; return this; },
        async run() {
          if (sql.startsWith('CREATE') || sql.startsWith('ALTER')) return { success: true };
          if (sql.startsWith('INSERT INTO users')) {
            const [id, email, password_hash, salt, created_at, subscription_status, trial_end, session_id, tier] = this.args;
            users.push({
              id, email, password_hash, salt, created_at, subscription_status, trial_end, session_id,
              tier: tier || 'trial',
              stripe_customer_id: null, stripe_subscription_id: null, plan: null,
            });
            return { success: true };
          }
          if (sql.includes('user_positions')) {
            const [user_id, kind, data, updated_at] = this.args;
            const i = rows.findIndex(r => r.user_id === user_id && r.kind === kind);
            const row = { user_id, kind, data, updated_at };
            if (i >= 0) rows[i] = row;
            else rows.push(row);
            return { success: true };
          }
          throw new Error('Unhandled run: ' + sql.slice(0, 80));
        },
        async first() {
          if (sql.startsWith('SELECT data, updated_at FROM user_positions')) {
            const [user_id, kind] = this.args;
            return rows.find(r => r.user_id === user_id && r.kind === kind) || null;
          }
          if (sql.startsWith('SELECT id FROM users WHERE email')) {
            const u = users.find(u => u.email === this.args[0]);
            return u ? { id: u.id } : null;
          }
          if (sql.startsWith('SELECT session_id')) {
            const u = users.find(u => u.id === this.args[0]);
            return u ? { session_id: u.session_id || null } : null;
          }
          if (sql.startsWith('SELECT tier, email')) {
            const u = users.find(u => u.id === this.args[0]);
            return u ? { tier: u.tier || 'trial', email: u.email } : null;
          }
          if (sql.startsWith('SELECT * FROM users')) return users.find(u => u.id === this.args[0]) || null;
          if (sql.startsWith('CREATE') || sql.startsWith('ALTER')) return null;
          throw new Error('Unhandled first: ' + sql.slice(0, 80));
        },
        async all() { return { results: [] }; },
      };
      return api;
    },
  };
}

function envWith(db) {
  return {
    DB: db,
    JWT_SECRET: 'test-jwt',
    STRIPE_WEBHOOK_SECRET: 'whsec',
    STRIPE_SECRET_KEY: 'sk',
    ...PRICES,
  };
}

async function signupToken(db) {
  const res = await handleSignup(new Request('https://w/auth/signup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://n716739x.github.io' },
    body: JSON.stringify({ email: 'u@example.com', password: 'password1' }),
  }), envWith(db));
  const body = await res.json();
  const user = db.users[0];
  if (user) {
    user.subscription_status = 'trialing';
    user.trial_end = Math.floor(Date.now() / 1000) + 86400;
  }
  return body.token;
}

test('mergeUserPositions keeps newest per id from server and local', () => {
  const server = [{ id: 'a', ticker: 'SLV', updatedAt: 100 }];
  const local = [
    { id: 'a', ticker: 'SLV', call: 55, updatedAt: 200 },
    { id: 'b', ticker: 'AMD', updatedAt: 50 },
  ];
  const merged = mergeUserPositions(server, local);
  assert.equal(merged.length, 2);
  const a = merged.find(x => x.id === 'a');
  assert.equal(a.call, 55);
  assert.equal(positionEntryUpdatedAt(a), 200);
});

test('validatePositionsBlob rejects non-array and oversize payload', () => {
  assert.equal(validatePositionsBlob({}).ok, false);
  const big = [{ id: 'x', pad: 'x'.repeat(POSITIONS_MAX_BYTES) }];
  assert.equal(validatePositionsBlob(big).ok, false);
  assert.equal(validatePositionsBlob([{ id: 'ok', ticker: 'SLV' }]).ok, true);
});

test('GET and PUT /api/positions require auth and persist JSON', async () => {
  const db = positionsDb();
  const token = await signupToken(db);
  const env = envWith(db);

  const getAnon = await worker.fetch(new Request('https://w/api/positions?kind=msl', {
    method: 'GET',
    headers: { Origin: 'https://n716739x.github.io' },
  }), env);
  assert.equal(getAnon.status, 401);

  const payload = [{ id: 'slv-1', ticker: 'SLV', call: 40, short: 38, put: 30, updatedAt: 999 }];
  const putRes = await worker.fetch(new Request('https://w/api/positions', {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + token,
      Origin: 'https://n716739x.github.io',
    },
    body: JSON.stringify({ kind: 'msl', data: payload }),
  }), env);
  assert.equal(putRes.status, 200);

  const getRes = await worker.fetch(new Request('https://w/api/positions?kind=msl', {
    method: 'GET',
    headers: { Authorization: 'Bearer ' + token, Origin: 'https://n716739x.github.io' },
  }), env);
  const got = await getRes.json();
  assert.equal(got.data[0].ticker, 'SLV');
});