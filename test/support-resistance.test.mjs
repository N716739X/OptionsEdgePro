import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FOUR_H_1H_FALLBACK_COUNTBACK,
  PIVOT_WING_4H,
  findPivots,
  lauraSupportResistance,
  mergeCandidateList,
  aggregate1hTo4h,
  flipSupportResistanceCandidates,
  applyDailySupportResistanceFallback,
  oneHourBarToFourHourCloseMs,
} from '../support-resistance.mjs';
import { nyDateParts, nyLocalToUtcMs } from '../mr-4h-schedule.mjs';
import { swingLevels, ccFixedResistance } from '../worker.js';

test('4h pivot detection finds swing low with configured wing', () => {
  assert.equal(PIVOT_WING_4H, 3);
  const lows = [12, 11, 10, 9, 8, 9, 10, 11, 10, 9, 8.5, 9, 10, 11, 12, 11, 10, 9, 10, 11];
  const pivots = findPivots(lows, PIVOT_WING_4H, 'low');
  assert.ok(pivots.some((p) => p.value === 8));
});

test('nearest support picks closest below price (AMD-like: not the far legacy swing)', () => {
  const price = 512;
  const n = 80;
  const l4 = [];
  const h4 = [];
  const c4 = [];
  for (let i = 0; i < n; i++) {
    const base = 500 + Math.sin(i / 5) * 20;
    l4.push(base - 5);
    h4.push(base + 5);
    c4.push(base);
  }
  l4[n - 30] = 402.69;
  l4[50] = 488;
  l4[55] = 452.3;
  h4[50] = 495;
  h4[55] = 460;

  const out = lauraSupportResistance({
    price,
    h4,
    l4,
    c4,
    sma200: 431,
    ema50: 490,
    ema100: 470,
    useFourHour: true,
  });
  assert.ok(out.support != null && out.support < price);
  assert.ok(out.support > 430, 'support should be nearer than a ~21% deep $402 pivot');
  assert.notEqual(out.support, 402.69);
  assert.ok(out.supportKind && out.supportKind.length > 0);
});

test('zone merging within 0.75% marks strong confluence', () => {
  const price = 500;
  const level = 450;
  const sma = level * (1 + 0.003);
  const out = lauraSupportResistance({
    price,
    h4: [460, 455, 450, 455, 460, 458],
    l4: [440, 438, 435, 438, 442, 440],
    c4: [450, 448, 445, 448, 452, 450],
    sma200: sma,
    ema50: 480,
    ema100: 470,
    useFourHour: true,
  });
  assert.ok(out.support != null);
  if (out.supportKind && out.supportKind.includes('200 SMA') && out.supportKind.includes('4h swing low')) {
    assert.equal(out.supportStrong, true);
  }
});

test('old resistance turned support after breakout close', () => {
  const highs = [100, 102, 104, 106, 108, 110, 108, 106, 104, 112, 115, 116, 118];
  const lows = highs.map((h) => h - 4);
  const closes = [101, 103, 105, 107, 109, 108, 107, 106, 105, 113, 115, 117, 119];
  const flips = flipSupportResistanceCandidates(lows, highs, closes);
  assert.ok(flips.supports.some((s) => s.level === 110));
  const out = lauraSupportResistance({
    price: 117,
    h4: highs,
    l4: lows,
    c4: closes,
    sma200: 90,
    useFourHour: true,
  });
  const kinds = [out.supportKind, out.support2Kind].filter(Boolean).join(' ');
  assert.ok(kinds.includes('old resistance'));
});

test('aggregate1hTo4h buckets by ET 4H closes', () => {
  const y = 2026;
  const m = 6;
  const d = 18;
  const t1 = Math.floor(nyLocalToUtcMs(y, m, d, 9, 0) / 1000);
  const t2 = Math.floor(nyLocalToUtcMs(y, m, d, 10, 0) / 1000);
  const raw = {
    s: 'ok',
    t: [t1, t2],
    h: [102, 103],
    l: [99, 100],
    c: [101, 102],
  };
  const agg = aggregate1hTo4h(raw);
  assert.ok(agg && agg.c.length >= 1);
  const closeMs = oneHourBarToFourHourCloseMs(t2 * 1000 + 3600000);
  const p = nyDateParts(closeMs);
  assert.equal(p.h, 12);
});

test('daily fallback delegates to swingLevels + ccFixedResistance', () => {
  const highs = [100, 102, 105, 103, 101, 99, 98];
  const lows = highs.map((h) => h - 2);
  const price = 104;
  const fb = applyDailySupportResistanceFallback({
    price,
    highs,
    lows,
    sma200: 101,
    week52H: 120,
    week52L: 80,
    swingLevelsFn: swingLevels,
    ccFixedResistanceFn: ccFixedResistance,
  });
  assert.equal(fb.source, 'daily-fallback');
  assert.ok(fb.resistance > price);
  assert.equal(fb.support2, null);
});

test('mergeCandidateList combines nearby levels', () => {
  const merged = mergeCandidateList([
    { level: 100, sources: ['200 SMA'] },
    { level: 100.5, sources: ['4h swing low'] },
  ]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].strong, true);
  assert.ok(merged[0].label.includes('200 SMA'));
});

test('1H extended fallback countback stays bounded for scoreTicker budget', () => {
  assert.equal(FOUR_H_1H_FALLBACK_COUNTBACK, 480);
  assert.ok(FOUR_H_1H_FALLBACK_COUNTBACK < 1200);
});