import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildAnalyzerMrCardPatch } from '../analyzer-mr.mjs';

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