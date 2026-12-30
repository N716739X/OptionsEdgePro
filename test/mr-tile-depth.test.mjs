import assert from 'node:assert/strict';
import { test } from 'node:test';
import { classifyMrTileDepth, priceAtSupportOrSma } from '../mr-tile-depth.mjs';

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

test('priceAtSupportOrSma uses SMA and support touch bands', () => {
  assert.equal(priceAtSupportOrSma(100, 99, null), true);
  assert.equal(priceAtSupportOrSma(100, 90, null), false);
  assert.equal(priceAtSupportOrSma(102, null, 100), true);
});