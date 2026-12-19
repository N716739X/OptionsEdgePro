import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scorePositionHealth } from '../holding-health.mjs';

test('stock position health is ungraded share line', () => {
  const pos = { type: 'stock', symbol: 'TSLA', units: 10, qty: 10 };
  const h = scorePositionHealth(pos, {
    now: new Date('2026-01-01T12:00:00Z'),
    mrApiSignal: { mr_value: 0.45, source: 'webhook', updated_at: Date.parse('2026-01-01T10:00:00Z') },
  });
  assert.equal(h.ungraded, true);
  assert.equal(h.excludeFromSummary, true);
  assert.equal(h.score, null);
  assert.match(h.lauraLine, /Shares — MR \+0\.45/);
});

test('option-like other position still uses graded health', () => {
  const pos = { type: 'option', symbol: 'AAPL', units: 1, qty: 1 };
  const h = scorePositionHealth(pos, { alerts: [] });
  assert.equal(h.ungraded, undefined);
  assert.ok(typeof h.score === 'number');
});