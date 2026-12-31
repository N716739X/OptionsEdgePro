/**
 * Compare IA MR proxy (MarketData 4H extended) to stored webhook readings on closed bars.
 */

import {
  computeClosedBarIaMrForWebhook,
} from './ia-mean-reversion.mjs';
import { mrBarCloseMsFromKey } from './mr-4h-schedule.mjs';
import { loadFourHourExtendedCandles } from './support-resistance.mjs';

export const MR_IA_CALIB_TICKERS = ['MU', 'TSLA', 'SPCX', 'NVDA', 'QQQ'];
export const MR_IA_CALIB_MAX_ABS_DIFF = 0.15;

function finite(n) {
  const v = Number(n);
  return Number.isFinite(v) ? v : null;
}

/**
 * @param {object} mrRecord { value, barKey|bar_key, source }
 * @param {object} fourHour candles
 */
export function diffIaMrToWebhook(mrRecord, fourHour) {
  if (!mrRecord || mrRecord.source === 'manual') {
    return { skip: 'manual_or_missing' };
  }
  const webhook = finite(mrRecord.value != null ? mrRecord.value : mrRecord.mr_value);
  const barKey = mrRecord.barKey != null ? mrRecord.barKey : mrRecord.bar_key;
  if (webhook == null || barKey == null || !Number.isFinite(Number(barKey))) {
    return { skip: 'no_webhook_or_bar_key' };
  }
  const computed = computeClosedBarIaMrForWebhook(fourHour, barKey);
  if (computed == null) {
    return { skip: 'insufficient_candles' };
  }
  const absDiff = Math.abs(computed - webhook);
  return {
    webhook,
    computed,
    absDiff,
    barKey: Number(barKey),
    barCloseMs: mrBarCloseMsFromKey(barKey),
    via: fourHour.via || '4H',
  };
}

export function summarizeCalibrationDiffs(rows) {
  const diffs = rows.map((r) => r.absDiff).filter((d) => d != null && Number.isFinite(d));
  if (!diffs.length) {
    return { count: 0, typicalAbsDiff: null, maxAbsDiff: null, pass: false };
  }
  diffs.sort((a, b) => a - b);
  const mid = Math.floor(diffs.length / 2);
  const typical = diffs.length % 2 ? diffs[mid] : (diffs[mid - 1] + diffs[mid]) / 2;
  const max = diffs[diffs.length - 1];
  return {
    count: diffs.length,
    typicalAbsDiff: typical,
    maxAbsDiff: max,
    pass: max <= MR_IA_CALIB_MAX_ABS_DIFF,
  };
}

/**
 * @param {{ tickers?: string[], mrMap: object, getJson: Function, env: object }} opts
 */
export async function runIaMrCalibration(opts) {
  const tickers = opts.tickers || MR_IA_CALIB_TICKERS;
  const mrMap = opts.mrMap || {};
  const getJson = opts.getJson;
  const env = opts.env;
  const rows = [];
  for (const tk of tickers) {
    const ticker = String(tk).toUpperCase();
    const rec = mrMap[ticker];
    if (!rec) {
      rows.push({ ticker, skip: 'no_signal' });
      continue;
    }
    const fourHour = await loadFourHourExtendedCandles(ticker, getJson, env);
    if (!fourHour) {
      rows.push({ ticker, skip: 'no_four_hour' });
      continue;
    }
    const row = diffIaMrToWebhook(rec, fourHour);
    rows.push({ ticker, ...row });
  }
  const summary = summarizeCalibrationDiffs(rows);
  return { tickers, rows, summary, maxAllowed: MR_IA_CALIB_MAX_ABS_DIFF };
}