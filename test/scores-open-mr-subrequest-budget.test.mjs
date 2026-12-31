import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { nyLocalToUtcMs } from '../mr-4h-schedule.mjs';
import {
  attachOpenMrToScore,
  createOpenMrCaptureBudget,
  OPEN_MR_MAX_CAPTURE_FETCHES_PER_SCORES,
  openMrScoresInvocationStats,
  resetOpenMrScoresInvocationStats,
  resetOpenMrSchemaLatch,
} from '../mr-open-snapshot-worker.mjs';

const WATCHLIST_12 = [
  'MU', 'TSLA', 'NVDA', 'AMD', 'AVGO', 'AMZN', 'GOOG', 'META', 'MSFT', 'NFLX', 'SMCI', 'COIN',
];

function createOpenMrDb() {
  const rows = new Map();
  let d1Ops = 0;
  const db = {
    get d1Ops() { return d1Ops; },
    prepare(sql) {
      const q = String(sql);
      return {
        args: [],
        bind(...a) { this.args = a; return this; },
        async run() {
          d1Ops += 1;
          if (q.includes('CREATE TABLE')) return { success: true };
          if (q.includes('INTO user_mr_open_snap')) {
            const key = `${this.args[0]}|${this.args[1]}|${this.args[2]}`;
            rows.set(key, { mr_value: this.args[3], captured_at: this.args[4] });
          }
          return { success: true };
        },
        async first() {
          d1Ops += 1;
          if (q.includes('FROM user_mr_open_snap')) {
            const key = `${this.args[0]}|${this.args[1]}|${this.args[2]}`;
            const row = rows.get(key);
            return row ? { mr_value: row.mr_value, captured_at: row.captured_at } : null;
          }
          return null;
        },
      };
    },
  };
  return db;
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

test('handleScores path skips attachOpenMrToScore entirely when display flag is off', () => {
  const src = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
  const block = src.slice(
    src.indexOf('export async function scoreWatchlistTickersForApi'),
    src.indexOf('// ── Main fetch handler'),
  );
  assert.match(block, /openMrDisplayOn/);
  assert.match(block, /if \(openMrDisplayOn\)/);
  assert.doesNotMatch(block, /attachOpenMrToScore\([\s\S]*?\);[\s\S]*attachOpenMrToScore/s);
});

test('initDB on scores path does not create open-MR or calibration tables (post-#231 hot-path fix)', () => {
  const src = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
  const init = src.slice(src.indexOf('async function initDB'), src.indexOf('function json(data'));
  assert.doesNotMatch(init, /CREATE TABLE IF NOT EXISTS user_mr_open_snap/);
  assert.doesNotMatch(init, /CREATE TABLE IF NOT EXISTS mr_ia_calibration/);
});

test('12-ticker watchlist with OPEN_MR_DISPLAY_ENABLED off: zero open-MR fetches and D1', async () => {
  resetOpenMrScoresInvocationStats();
  resetOpenMrSchemaLatch();
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  const env = { DB: createOpenMrDb(), MD_TOKEN: 'tok' };
  const mrRecord = {
    value: -1.45,
    source: 'webhook',
    barKey: nyLocalToUtcMs(2026, 6, 2, 4, 0),
    updatedAt: now - 3600000,
  };
  let fetchCalls = 0;
  const getJson = async () => {
    fetchCalls += 1;
    return mock4hCloses();
  };
  for (const tk of WATCHLIST_12) {
    const scoreRow = { ticker: tk, price: 92, ethMr: { value: -1.45, source: 'webhook' } };
    const out = await attachOpenMrToScore(env, 'user-1', tk, scoreRow, mrRecord, getJson, now);
    assert.equal(out.ethMr.openMr, undefined);
  }
  assert.equal(fetchCalls, 0);
  assert.equal(openMrScoresInvocationStats.marketDataFetches, 0);
  assert.equal(openMrScoresInvocationStats.d1Statements, 0);
});

test('when display flag is on, capture fetches respect per-scores budget', async () => {
  resetOpenMrScoresInvocationStats();
  resetOpenMrSchemaLatch();
  const now = nyLocalToUtcMs(2026, 6, 2, 10, 0);
  const env = { DB: createOpenMrDb(), MD_TOKEN: 'tok', OPEN_MR_DISPLAY_ENABLED: 'true' };
  const mrRecord = {
    value: -1.45,
    source: 'webhook',
    barKey: nyLocalToUtcMs(2026, 6, 2, 4, 0),
    updatedAt: now - 3600000,
  };
  const budget = createOpenMrCaptureBudget(OPEN_MR_MAX_CAPTURE_FETCHES_PER_SCORES);
  for (let i = 0; i < 12; i++) {
    await attachOpenMrToScore(
      env,
      'user-1',
      WATCHLIST_12[i],
      { ticker: WATCHLIST_12[i], price: 90 + i, ethMr: { value: -1.45, source: 'webhook' } },
      mrRecord,
      async () => mock4hCloses(),
      now,
      budget,
    );
  }
  assert.equal(openMrScoresInvocationStats.marketDataFetches, OPEN_MR_MAX_CAPTURE_FETCHES_PER_SCORES);
});