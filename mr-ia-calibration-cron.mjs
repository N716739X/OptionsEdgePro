/**
 * Cron: compare IA MR proxy to webhook readings; persist for D1 SQL inspection (no auth).
 */

import { diffIaMrToWebhook } from './mr-ia-calibration.mjs';
import { loadFourHourExtendedCandles } from './support-resistance.mjs';

export const MR_IA_CALIB_CRON_TICKER_LIMIT = 5;
/** Enough for IA_MR_MIN_CLOSES (30) with a small margin; still far below scoring’s 300. */
export const MR_IA_CALIB_CRON_COUNTBACK = 32;
/** Hard cap on MarketData candle fetches in one scheduled calibration run. */
export const MR_IA_CALIB_CRON_MAX_FETCHES = 5;

export const MR_IA_CALIBRATION_DDL = `CREATE TABLE IF NOT EXISTS mr_ia_calibration (
  ticker TEXT NOT NULL,
  bar_key INTEGER NOT NULL,
  webhook_mr REAL,
  computed_mr REAL,
  abs_diff REAL,
  computed_at INTEGER NOT NULL,
  PRIMARY KEY (ticker, bar_key)
)`;

const PREFERRED_TICKERS = ['MU', 'TSLA', 'SPCX', 'NVDA', 'QQQ'];

export async function ensureMrIaCalibrationTable(db) {
  if (!db) return;
  try { await db.prepare(MR_IA_CALIBRATION_DDL).run(); } catch (e) { /* best-effort */ }
}

function finite(n) {
  const v = Number(n);
  return Number.isFinite(v) ? v : null;
}

/**
 * Up to `limit` distinct tickers with webhook rows (user overrides global per ticker).
 */
export async function selectWebhookSignalsForCalibration(db, limit = MR_IA_CALIB_CRON_TICKER_LIMIT) {
  const map = {};
  if (!db) return [];
  try {
    const global = await db.prepare(
      "SELECT ticker, mr_value, bar_key, updated_at FROM mr_signals WHERE bar_key IS NOT NULL AND mr_value IS NOT NULL"
    ).all();
    for (const r of ((global && global.results) || [])) {
      const tk = String(r.ticker || '').toUpperCase();
      if (!tk) continue;
      map[tk] = { ticker: tk, mr_value: r.mr_value, bar_key: r.bar_key, updated_at: r.updated_at, source: 'webhook' };
    }
  } catch (e) { /* optional */ }
  try {
    const user = await db.prepare(
      "SELECT ticker, mr_value, bar_key, source, updated_at FROM user_mr_signals WHERE bar_key IS NOT NULL AND mr_value IS NOT NULL"
    ).all();
    for (const r of ((user && user.results) || [])) {
      if (r.source === 'manual') continue;
      const tk = String(r.ticker || '').toUpperCase();
      if (!tk) continue;
      const prev = map[tk];
      if (!prev || Number(r.updated_at || 0) >= Number(prev.updated_at || 0)) {
        map[tk] = { ticker: tk, mr_value: r.mr_value, bar_key: r.bar_key, updated_at: r.updated_at, source: r.source || 'webhook' };
      }
    }
  } catch (e) { /* optional */ }
  const keys = Object.keys(map);
  const ordered = [];
  for (const pref of PREFERRED_TICKERS) {
    if (map[pref] && ordered.length < limit) ordered.push(map[pref]);
  }
  const rest = keys.filter((k) => !PREFERRED_TICKERS.includes(k))
    .sort((a, b) => Number(map[b].updated_at || 0) - Number(map[a].updated_at || 0));
  for (const tk of rest) {
    if (ordered.length >= limit) break;
    ordered.push(map[tk]);
  }
  return ordered.slice(0, limit);
}

export async function persistCalibrationRow(db, row, computedAtMs) {
  if (!db || !row || row.ticker == null || row.barKey == null) return;
  if (row.absDiff == null || !Number.isFinite(row.absDiff)) return;
  await db.prepare(
    'INSERT OR REPLACE INTO mr_ia_calibration (ticker, bar_key, webhook_mr, computed_mr, abs_diff, computed_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(
    row.ticker,
    row.barKey,
    row.webhook,
    row.computed,
    row.absDiff,
    computedAtMs,
  ).run();
}

/**
 * @param {object} env
 * @param {{ getJson?: Function, maxFetches?: number }} deps — no full initDB; schema only via ensureMrIaCalibrationTable
 */
export async function runIaMrCalibrationCron(env, deps) {
  if (!env?.DB || !env.MD_TOKEN) return { skipped: 'no_db_or_md' };
  await ensureMrIaCalibrationTable(env.DB);
  const signals = await selectWebhookSignalsForCalibration(env.DB, MR_IA_CALIB_CRON_TICKER_LIMIT);
  if (!signals.length) return { written: 0, tickers: [] };

  const getJson = (deps && deps.getJson) || (async (url) => {
    const res = await fetch(url);
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return res.json();
  });
  const maxFetches = (deps && deps.maxFetches != null)
    ? Number(deps.maxFetches)
    : MR_IA_CALIB_CRON_MAX_FETCHES;
  let fetchesUsed = 0;

  const now = Date.now();
  const written = [];
  for (const sig of signals) {
    if (fetchesUsed >= maxFetches) break;
    const ticker = sig.ticker;
    let fourHour = null;
    try {
      fetchesUsed += 1;
      fourHour = await loadFourHourExtendedCandles(ticker, getJson, env, { countback: MR_IA_CALIB_CRON_COUNTBACK });
    } catch (e) { /* skip ticker */ }
    if (!fourHour) continue;
    const rec = { value: finite(sig.mr_value), barKey: sig.bar_key, source: 'webhook' };
    const diff = diffIaMrToWebhook(rec, fourHour);
    if (diff.skip || diff.absDiff == null) continue;
    const row = { ticker, ...diff };
    try {
      await persistCalibrationRow(env.DB, row, now);
      written.push(ticker);
    } catch (e) { /* best-effort */ }
  }
  return { written: written.length, tickers: written, computedAt: now };
}