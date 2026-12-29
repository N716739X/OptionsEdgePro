import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('health summary chips list tickers and focus holdings', () => {
  assert.match(dev, /renderHoldingsHealthSummaryChip/);
  assert.match(dev, /focusHoldingsHealthLevel/);
  assert.match(dev, /need action/);
  assert.match(dev, /at risk/);
  assert.match(dev, /AT RISK — wait for roll window/);
  assert.match(dev, /hhCollectHealthSummary/);
});

test('holding cards show NEEDS ACTION / WATCH tags from hhCardStatus', () => {
  assert.match(dev, /NEEDS ACTION/);
  assert.match(dev, /hhCardStatus/);
  assert.match(dev, /holdings-health-status-tag/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});