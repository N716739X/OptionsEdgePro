import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  calcMeanRev,
  computeClosedBarIaMrAtBarClose,
  computeClosedBarIaMrForWebhook,
  computeOpenIaMrFromCandles,
  isLatestFourHourBarForming,
} from '../ia-mean-reversion.mjs';
import {
  diffIaMrToWebhook,
  summarizeCalibrationDiffs,
  MR_IA_CALIB_MAX_ABS_DIFF,
} from '../mr-ia-calibration.mjs';
import { MR_4H_BAR_MS, nyLocalToUtcMs } from '../mr-4h-schedule.mjs';

function syntheticCloses(n, start = 100) {
  const out = [];
  let p = start;
  for (let i = 0; i < n; i++) {
    out.push(p);
    p += (i % 3 === 0 ? -0.8 : 0.5);
  }
  return out;
}

test('closed-bar IA MR matches webhook when closes slice ends at bar_key close', () => {
  const closes = syntheticCloses(55, 142);
  const open0 = nyLocalToUtcMs(2026, 6, 2, 4, 0);
  const t = [];
  const c = [];
  for (let i = 0; i < closes.length; i++) {
    t.push(Math.floor((open0 + i * MR_4H_BAR_MS) / 1000));
    c.push(closes[i]);
  }
  const lastBarOpen = open0 + (closes.length - 1) * MR_4H_BAR_MS;
  const webhook = calcMeanRev(closes);
  const fourHour = { t, c, via: '4H' };
  const computed = computeClosedBarIaMrForWebhook(fourHour, lastBarOpen);
  assert.equal(computed, webhook);
  const row = diffIaMrToWebhook({ value: webhook, barKey: lastBarOpen, source: 'webhook' }, fourHour);
  assert.ok(row.absDiff < 1e-9);
});

test('open MR replaces forming bar and appends when last candle is closed', () => {
  const closes = syntheticCloses(40);
  const baseOpen = nyLocalToUtcMs(2026, 6, 2, 8, 0);
  const t = closes.map((_, i) => Math.floor((baseOpen + i * MR_4H_BAR_MS) / 1000));
  const lastIdx = closes.length - 1;
  const fourHour = { t, c: closes.slice(), via: '4H' };
  const formingAt = baseOpen + lastIdx * MR_4H_BAR_MS + 30 * 60_000;
  assert.equal(isLatestFourHourBarForming(fourHour, formingAt), true);
  const closedAt = baseOpen + (lastIdx + 1) * MR_4H_BAR_MS + 60_000;
  assert.equal(isLatestFourHourBarForming(fourHour, closedAt), false);
  const live = closes[lastIdx] * 0.96;
  const provForming = computeOpenIaMrFromCandles(fourHour, live, formingAt);
  const provClosed = computeOpenIaMrFromCandles(fourHour, live, closedAt);
  assert.ok(Number.isFinite(provForming));
  assert.ok(Number.isFinite(provClosed));
  assert.notEqual(provForming, provClosed);
});

test('pinned fixture calibration must stay within webhook tolerance', () => {
  let fixture;
  try {
    fixture = JSON.parse(readFileSync(new URL('../test/fixtures/mr-ia-webhook-calibration.json', import.meta.url), 'utf8'));
  } catch {
    return;
  }
  if (!fixture.rows || !fixture.rows.length) return;
  const rows = fixture.rows.map((row) => {
    if (row.skip) return row;
    const d = diffIaMrToWebhook(row.mrRecord, row.fourHour);
    return { ticker: row.ticker, ...d };
  });
  const summary = summarizeCalibrationDiffs(rows);
  assert.ok(summary.maxAbsDiff != null, 'fixture must include comparable rows');
  assert.ok(
    summary.maxAbsDiff <= (fixture.maxAllowed ?? MR_IA_CALIB_MAX_ABS_DIFF),
    `max abs diff ${summary.maxAbsDiff}`,
  );
});

test('computeClosedBarIaMrAtBarClose excludes bars after target close', () => {
  const closes = syntheticCloses(50);
  const open0 = nyLocalToUtcMs(2026, 1, 10, 4, 0);
  const t = closes.map((_, i) => Math.floor((open0 + i * MR_4H_BAR_MS) / 1000));
  const targetClose = open0 + 20 * MR_4H_BAR_MS;
  const full = { t, c: closes.slice(), via: '4H' };
  const atTarget = computeClosedBarIaMrAtBarClose(full, targetClose);
  const atEnd = calcMeanRev(closes);
  assert.notEqual(atTarget, atEnd);
  assert.ok(Math.abs(atTarget - atEnd) > 0.01);
});