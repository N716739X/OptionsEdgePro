import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  AT_SUPPORT_PCT,
  AT_SMA_TOUCH_PCT,
  classifyMrTileDepth,
  priceAtSupportOrSma,
} from '../mr-tile-depth.mjs';

test('MR tile depth band boundaries', () => {
  assert.equal(classifyMrTileDepth(0.3).band, 'red');
  assert.equal(classifyMrTileDepth(-0.99).band, 'red');
  assert.equal(classifyMrTileDepth(-1.0).band, 'amber');
  assert.equal(classifyMrTileDepth(-1.49).band, 'amber');
  assert.equal(classifyMrTileDepth(-1.5).band, 'green');
  assert.equal(classifyMrTileDepth(-1.99).band, 'green');
  assert.equal(classifyMrTileDepth(-2.0).band, 'ideal');
  assert.equal(classifyMrTileDepth(-2.0).star, true);
  assert.equal(classifyMrTileDepth(-2.5).star, true);
});

test('AT_SUPPORT_PCT is 2% as a fraction', () => {
  assert.equal(AT_SUPPORT_PCT, 0.02);
  assert.equal(AT_SMA_TOUCH_PCT, 0.02);
});

test('priceAtSupportOrSma: SMA touch and support above level only', () => {
  assert.equal(priceAtSupportOrSma(100, 99, null), true);
  assert.equal(priceAtSupportOrSma(100, 90, null), false);
  assert.equal(priceAtSupportOrSma(101, null, 100), true);
  assert.equal(priceAtSupportOrSma(102.5, null, 100), false);
});

test('priceAtSupportOrSma: no levels → false', () => {
  assert.equal(priceAtSupportOrSma(100, null, null), false);
  assert.equal(priceAtSupportOrSma(100, NaN, null), false);
});

test('priceAtSupportOrSma: far above support → false', () => {
  assert.equal(priceAtSupportOrSma(150, null, 100), false);
  assert.equal(priceAtSupportOrSma(95, null, 100), false);
});