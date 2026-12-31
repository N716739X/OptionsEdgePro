import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  calcMeanRev,
  computeClosedBarIaMr,
  computeOpenIaMr,
  computeOpenIaMrFromCandles,
  openMrMatchesClosed,
} from '../ia-mean-reversion.mjs';
import { MR_4H_BAR_MS, nyLocalToUtcMs } from '../mr-4h-schedule.mjs';

function syntheticCloses(n, start = 100, drift = 0.1) {
  const out = [];
  let p = start;
  for (let i = 0; i < n; i++) {
    out.push(p);
    p += (i % 3 === 0 ? -0.8 : 0.5) + drift;
  }
  return out;
}

test('calcMeanRev is stable and within IA display range on synthetic 4H series', () => {
  const closes = syntheticCloses(60);
  const a = calcMeanRev(closes);
  const b = calcMeanRev(closes);
  assert.equal(a, b);
  assert.ok(Number.isFinite(a));
  assert.ok(a >= -5 && a <= 5);
});

test('computeOpenIaMr changes when live price moves the forming bar', () => {
  const closes = syntheticCloses(60);
  const closed = computeClosedBarIaMr(closes);
  const jump = computeOpenIaMr(closes, closes[closes.length - 1] * 0.97);
  assert.ok(Number.isFinite(closed));
  assert.ok(Number.isFinite(jump));
  assert.notEqual(closed, jump);
});

test('computeOpenIaMrFromCandles uses candle time to choose replace vs append', () => {
  const closes = syntheticCloses(45);
  const open0 = nyLocalToUtcMs(2026, 3, 1, 8, 0);
  const t = closes.map((_, i) => Math.floor((open0 + i * MR_4H_BAR_MS) / 1000));
  const fourHour = { t, c: closes.slice(), via: '4H' };
  const midForm = open0 + (closes.length - 1) * MR_4H_BAR_MS + 1_800_000;
  const afterClose = open0 + closes.length * MR_4H_BAR_MS + 1_800_000;
  const live = closes[closes.length - 1] * 1.02;
  assert.notEqual(
    computeOpenIaMrFromCandles(fourHour, live, midForm),
    computeOpenIaMrFromCandles(fourHour, live, afterClose),
  );
});

test('openMrMatchesClosed uses two-decimal display rounding', () => {
  assert.equal(openMrMatchesClosed(-1.451, -1.45), true);
  assert.equal(openMrMatchesClosed(-1.9, -1.85), false);
});