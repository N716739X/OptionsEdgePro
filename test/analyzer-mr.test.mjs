import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildAnalyzerMrCardPatch, formatAnalyzerMrValStr } from '../analyzer-mr.mjs';

test('buildAnalyzerMrCardPatch applies user webhook signal over empty card', () => {
  const patch = buildAnalyzerMrCardPatch('GOOG', {
    ethMr: null,
    apiSignal: {
      mr_value: 0.197,
      source: 'webhook',
      updated_at: 1_700_000_000_000,
      interval: '240',
    },
  });
  assert.ok(patch);
  assert.equal(patch.mr_value, 0.197);
  assert.equal(patch.signal, 'neutral');
  assert.equal(patch.source, 'webhook');
});

test('buildAnalyzerMrCardPatch returns null when no MR sources', () => {
  assert.equal(buildAnalyzerMrCardPatch('XYZ', { ethMr: null, apiSignal: null }), null);
});

test('LRCX: global webhook MR applies when analyzer card has no ethMr yet', () => {
  const updatedAt = 1_798_495_262_728;
  const patch = buildAnalyzerMrCardPatch('LRCX', {
    ethMr: null,
    apiSignal: {
      ticker: 'LRCX',
      mr_value: -0.698,
      source: 'webhook',
      updated_at: updatedAt,
      interval: '240',
      signal: 'neutral',
    },
  });
  assert.ok(patch);
  assert.equal(patch.mr_value, -0.698);
  assert.equal(patch.interval, '240');
  assert.equal(patch.signal, 'neutral');
  const label = formatAnalyzerMrValStr(-0.698, {
    interval: patch.interval,
    updatedAt: patch.updatedAt,
  });
  assert.match(label, /^-0\.70 \(4h,/);
});

test('formatAnalyzerMrValStr shows interval and age', () => {
  const now = 1_798_499_000_000;
  const label = formatAnalyzerMrValStr(-0.698, {
    interval: '240',
    updatedAt: now - 3600000,
  }, now);
  assert.equal(label, '-0.70 (4h, 1h ago)');
});