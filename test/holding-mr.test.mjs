import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  resolveHoldingsMr,
  formatMrAgeShort,
  buildUngradedStockShareHealth,
} from '../holding-mr.mjs';

test('resolveHoldingsMr prefers user webhook over stale card', () => {
  const r = resolveHoldingsMr('TSLA', {
    ethMr: { value: 0.1, source: 'webhook', updatedAt: 1000 },
    apiSignal: { mr_value: 0.45, source: 'webhook', updated_at: 2000 },
  });
  assert.equal(r.value, 0.45);
  assert.equal(r.updatedAt, 2000);
});

test('resolveHoldingsMr uses card when no api signal', () => {
  const r = resolveHoldingsMr('NVDA', {
    ethMr: { value: -1.2, source: 'webhook', updatedAt: 5000 },
    apiSignal: null,
  });
  assert.equal(r.value, -1.2);
});

test('resolveHoldingsMr manual from api wins', () => {
  const r = resolveHoldingsMr('ALAB', {
    apiSignal: { mr_value: 1.1, source: 'manual', updated_at: 9000 },
  });
  assert.equal(r.value, 1.1);
  assert.equal(r.source, 'manual');
});

test('buildUngradedStockShareHealth shows MR and age', () => {
  const now = Date.now();
  const h = buildUngradedStockShareHealth('TSLA', { value: 0.45, updatedAt: now - 2 * 3600000 }, now);
  assert.equal(h.ungraded, true);
  assert.equal(h.excludeFromSummary, true);
  assert.equal(h.primaryLine, 'Shares');
  assert.equal(h.mrGauge.signed, '+0.45');
  assert.equal(h.mrGauge.ageCompact, '2h');
  assert.match(h.hintLine, /Not graded/);
});

test('buildUngradedStockShareHealth without MR', () => {
  const h = buildUngradedStockShareHealth('SKHY', { value: null, updatedAt: null });
  assert.equal(h.primaryLine, 'Shares');
  assert.equal(h.mrGauge.hasFeed, false);
});