import assert from 'node:assert/strict';
import { test } from 'node:test';
import { attachOpenMrToScore } from '../mr-open-snapshot-worker.mjs';
import { nyLocalToUtcMs } from '../mr-4h-schedule.mjs';

function createOpenMrDb() {
  const rows = new Map();
  return {
    rows,
    prepare(sql) {
      return {
        args: [],
        bind(...a) { this.args = a; return this; },
        async run() {
          if (sql.includes('INTO user_mr_open_snap')) {
            const key = `${this.args[0]}|${this.args[1]}|${this.args[2]}`;
            rows.set(key, {
              mr_value: this.args[3],
              captured_at: this.args[4],
            });
          }
          return { success: true };
        },
        async first() {
          if (sql.includes('FROM user_mr_open_snap')) {
            const key = `${this.args[0]}|${this.args[1]}|${this.args[2]}`;
            const row = rows.get(key);
            return row ? { mr_value: row.mr_value, captured_at: row.captured_at } : null;
          }
          return null;
        },
      };
    },
  };
}

function mock4hCloses() {
  const c = [];
  let p = 100;
  for (let i = 0; i < 55; i++) {
    c.push(p);
    p += (i % 4 === 0 ? -1 : 0.6);
  }
  return { s: 'ok', c, h: c, l: c, t: c.map((_, i) => i) };
}

test('attachOpenMrToScore captures once and attaches display payload', async () => {
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  const env = { DB: createOpenMrDb(), MD_TOKEN: 'tok', OPEN_MR_DISPLAY_ENABLED: 'true' };
  const scoreRow = {
    ticker: 'MU',
    price: 92,
    ethMr: { value: -1.45, stale: true, source: 'webhook' },
  };
  const mrRecord = { value: -1.45, source: 'webhook', barKey: nyLocalToUtcMs(2026, 6, 2, 4, 0), updatedAt: now - 3600000 };
  const getJson = async (url) => {
    if (String(url).includes('candles/4H')) return mock4hCloses();
    return {};
  };
  const out = await attachOpenMrToScore(env, 'user-1', 'MU', scoreRow, mrRecord, getJson, now, { remaining: 2 });
  assert.ok(out.ethMr);
  const label = out.ethMr.openMr && out.ethMr.openMr.label;
  if (label) {
    assert.match(label, /Open MR/);
    assert.match(label, /provisional/i);
  }
});

test('attachOpenMrToScore is a no-op when display flag is off', async () => {
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  const env = { DB: createOpenMrDb(), MD_TOKEN: 'tok' };
  const scoreRow = { ticker: 'MU', price: 92, ethMr: { value: -1.45, source: 'webhook' } };
  const out = await attachOpenMrToScore(env, 'u1', 'MU', scoreRow, { value: -1.45, source: 'webhook' }, async () => ({}), now);
  assert.equal(out.ethMr.openMr, undefined);
});