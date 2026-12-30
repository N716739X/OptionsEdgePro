import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  compareMrForGradeTieBreak,
  mrTieFreshnessTier,
} from '../grade-sort-mr.mjs';

test('MR tie-break: deepest negative first (buy strategies)', () => {
  assert.ok(compareMrForGradeTieBreak(-1.3, 0, -0.13, 0, 'msl') < 0);
  assert.ok(compareMrForGradeTieBreak(-0.13, 0, 0.18, 0, 'put') < 0);
  assert.ok(compareMrForGradeTieBreak(0.18, 0, 0.24, 0, 'synth') < 0);
});

test('MR tie-break: fresh before stale/none', () => {
  assert.ok(compareMrForGradeTieBreak(-1, 0, -2, 1, 'msl') < 0);
  assert.ok(compareMrForGradeTieBreak(-1, 2, -2, 0, 'msl') > 0);
});

test('MR tie-break: CC prefers higher MR when fresh', () => {
  assert.ok(compareMrForGradeTieBreak(2.5, 0, 2.1, 0, 'cc') < 0);
});

test('mrTieFreshnessTier', () => {
  const now = Date.now();
  assert.equal(mrTieFreshnessTier(-1, { value: -1, barCloseMs: now }, now), 0);
  assert.equal(mrTieFreshnessTier(-1, null, now), 0);
  assert.equal(mrTieFreshnessTier(null, null, now), 2);
});