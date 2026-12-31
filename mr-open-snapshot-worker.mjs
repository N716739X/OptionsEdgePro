/**
 * Per-user cash-open MR snapshot (D1 + 4H candle compute). Display only — not used for grading.
 */

import {
  computeOpenIaMrFromCandles,
} from './ia-mean-reversion.mjs';
import {
  buildOpenMrPayload,
  inOpenMrWindow,
  isAfterCashEquityOpen,
  nySessionDateString,
  shouldSkipOpenMr,
} from './mr-open-snapshot.mjs';
import { loadFourHourExtendedCandles } from './support-resistance.mjs';
import { isOpenMrDisplayEnabled } from './open-mr-config.mjs';

const OPEN_MR_DDL = `CREATE TABLE IF NOT EXISTS user_mr_open_snap (
  user_id TEXT NOT NULL,
  ticker TEXT NOT NULL,
  session_date TEXT NOT NULL,
  mr_value REAL NOT NULL,
  captured_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, ticker, session_date)
)`;

const SCORE_FOUR_H_SR_BUDGET_MS = 12000;

export async function ensureOpenMrTable(db) {
  if (!db) return;
  try { await db.prepare(OPEN_MR_DDL).run(); } catch (e) { /* best-effort */ }
}

export async function readOpenMrSnap(env, userId, ticker, sessionDate) {
  if (!env?.DB || !userId || !ticker || !sessionDate) return null;
  try {
    await ensureOpenMrTable(env.DB);
    const row = await env.DB.prepare(
      'SELECT mr_value, captured_at FROM user_mr_open_snap WHERE user_id = ? AND ticker = ? AND session_date = ?'
    ).bind(userId, ticker, sessionDate).first();
    if (!row) return null;
    return { value: row.mr_value, capturedAt: row.captured_at };
  } catch (e) {
    return null;
  }
}

export async function writeOpenMrSnap(env, userId, ticker, sessionDate, value, capturedAt) {
  if (!env?.DB || !userId || !ticker || !sessionDate || value == null) return;
  try {
    await ensureOpenMrTable(env.DB);
    await env.DB.prepare(
      'INSERT OR REPLACE INTO user_mr_open_snap (user_id, ticker, session_date, mr_value, captured_at) VALUES (?, ?, ?, ?, ?)'
    ).bind(userId, ticker, sessionDate, value, capturedAt).run();
  } catch (e) { /* best-effort */ }
}

async function loadFourHourForOpenMr(ticker, env, getJson) {
  let timer;
  try {
    return await Promise.race([
      loadFourHourExtendedCandles(ticker, getJson, env),
      new Promise((resolve) => { timer = setTimeout(() => resolve(null), SCORE_FOUR_H_SR_BUDGET_MS); }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Ensure one open MR per session after cash open; attach display payload to score row ethMr.
 */
export async function attachOpenMrToScore(env, userId, ticker, scoreRow, mrRecord, getJson, nowMs) {
  if (!isOpenMrDisplayEnabled(env)) return scoreRow;
  if (!scoreRow || !userId || !Number.isFinite(scoreRow.price)) return scoreRow;
  if (!mrRecord || mrRecord.source === 'manual') return scoreRow;
  const now = nowMs == null ? Date.now() : nowMs;
  if (!inOpenMrWindow(now)) return scoreRow;

  const sessionDate = nySessionDateString(now);
  const closedMr = mrRecord.value;
  let snap = await readOpenMrSnap(env, userId, ticker, sessionDate);

  if (!snap && isAfterCashEquityOpen(now)) {
    const fourHour = await loadFourHourForOpenMr(ticker, env, getJson);
    const openVal = fourHour ? computeOpenIaMrFromCandles(fourHour, scoreRow.price, now) : null;
    if (openVal != null && !shouldSkipOpenMr({ closedMr, openMr: openVal, mrRecord, nowMs: now })) {
      await writeOpenMrSnap(env, userId, ticker, sessionDate, openVal, now);
      snap = { value: openVal, capturedAt: now };
    }
  }

  const payload = buildOpenMrPayload(snap, mrRecord, closedMr, now);
  if (payload && scoreRow.ethMr) {
    scoreRow.ethMr.openMr = payload;
  } else if (payload) {
    scoreRow.ethMr = Object.assign({}, scoreRow.ethMr || {}, { openMr: payload });
  }
  return scoreRow;
}