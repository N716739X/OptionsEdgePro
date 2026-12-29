import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('analyzer fetchPriceData tries TwelveData when candles have <200 bars', () => {
  assert.match(dev, /needsExternalSma200Fallback/);
  assert.match(dev, /if \(needsExternalSma200Fallback\(ind\)\)/);
  assert.doesNotMatch(dev, /if \(!ind\) \{\s*try \{\s*var smaData = await fetchTD\('sma'/);
});

test('price bar shows short-history label for 200 SMA', () => {
  assert.match(dev, /sma200StatValueHtml/);
  assert.match(dev, /n\/a \(<200 days of history\)/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});