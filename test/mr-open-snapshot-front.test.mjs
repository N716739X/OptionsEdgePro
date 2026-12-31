import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('dashboard shows open MR helper without using it for grading', () => {
  assert.match(dev, /var OPEN_MR_DISPLAY_ENABLED = false/);
  assert.match(dev, /function mrOpenProvHtml/);
  assert.match(dev, /mr-open-prov/);
  assert.match(dev, /mrOpenProvHtml\(cardRow\.ethMr\)/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});