import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  mrGaugeLabel,
  mrGaugeMarkerPct,
  mrGaugeStale,
  mrGaugeTickPct,
  buildMrGaugeModel,
  MR_GAUGE_STALE_MS,
  buildMrGaugeHtml,
} from '../holding-mr.mjs';

test('mrGaugeLabel zones', () => {
  assert.equal(mrGaugeLabel(-2.5), 'Oversold');
  assert.equal(mrGaugeLabel(-2), 'Oversold');
  assert.equal(mrGaugeLabel(-1.5), 'Leaning low');
  assert.equal(mrGaugeLabel(-1), 'Leaning low');
  assert.equal(mrGaugeLabel(0), 'Neutral');
  assert.equal(mrGaugeLabel(0.99), 'Neutral');
  assert.equal(mrGaugeLabel(1.5), 'Leaning high');
  assert.equal(mrGaugeLabel(2), 'Stretched');
  assert.equal(mrGaugeLabel(3), 'Stretched');
});

test('mrGaugeMarkerPct clamps to scale ends', () => {
  assert.equal(mrGaugeMarkerPct(-3), mrGaugeMarkerPct(-2.5));
  assert.equal(mrGaugeMarkerPct(3), mrGaugeMarkerPct(2.5));
  assert.equal(mrGaugeTickPct(-2), 10);
  assert.equal(mrGaugeTickPct(0), 50);
  assert.equal(mrGaugeTickPct(2), 90);
});

test('stale after 8h threshold', () => {
  const now = Date.parse('2026-01-10T20:00:00Z');
  assert.equal(mrGaugeStale(now - MR_GAUGE_STALE_MS, now), false);
  assert.equal(mrGaugeStale(now - MR_GAUGE_STALE_MS - 1, now), true);
});

test('buildMrGaugeModel flags stale and compact age', () => {
  const now = Date.parse('2026-01-10T20:00:00Z');
  const m = buildMrGaugeModel({ value: 2.25, updatedAt: now - 20 * 3600000 }, now);
  assert.equal(m.label, 'Stretched');
  assert.equal(m.ageCompact, '20h');
  assert.equal(m.stale, true);
  assert.match(buildMrGaugeHtml(m), /mr-gauge-marker/);
  assert.match(buildMrGaugeHtml(m), /stale/);
});

test('empty feed renders dashed track', () => {
  const m = buildMrGaugeModel({ value: null, updatedAt: null });
  assert.equal(m.hasFeed, false);
  assert.match(buildMrGaugeHtml(m), /mr-gauge-empty/);
  assert.match(buildMrGaugeHtml(m), /No MR feed/);
});