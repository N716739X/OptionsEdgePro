import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  analyzerSma200Stat,
  needsExternalSma200Fallback,
  sma200FromCloseSeries,
  SMA200_MIN_BARS,
} from '../daily-sma-analyzer.mjs';

test('sma200FromCloseSeries needs 200 closes', () => {
  const short = Array(120).fill(10);
  const r = sma200FromCloseSeries(short);
  assert.equal(r.dailyBarCount, 120);
  assert.ok(Number.isNaN(r.sma200));
  const long = Array(260).fill(5);
  const r2 = sma200FromCloseSeries(long);
  assert.equal(r2.dailyBarCount, 260);
  assert.equal(r2.sma200, 5);
});

test('needsExternalSma200Fallback when candles exist but SMA not computable', () => {
  assert.equal(needsExternalSma200Fallback(null), true);
  assert.equal(needsExternalSma200Fallback({ sma200: NaN, closes: [1, 2], dailyBarCount: 2 }), true);
  assert.equal(needsExternalSma200Fallback({ sma200: 42.5, dailyBarCount: 200 }), false);
});

test('analyzerSma200Stat labels short history like SPCX', () => {
  const s = analyzerSma200Stat(NaN, 118);
  assert.equal(s.type, 'short_history');
  assert.match(s.text, /<\s*200 days of history/);
  assert.equal(analyzerSma200Stat(12.34, 200).type, 'value');
});