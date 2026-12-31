import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('per-ticker score errors use phase 2 and stale-recovery when possible', () => {
  const refresh = dev.slice(dev.indexOf('function refreshDashboard'), dev.indexOf('// Initial load'));
  assert.match(refresh, /scoreFailureReason\s*\|\|\s*s\.error/);
  assert.match(refresh, /s\.price\s*!=\s*null\s*\|\|\s*s\.staleFromCache/);
  assert.match(refresh, /applyServerScores\(s\)/);
  assert.match(refresh, /phase:\s*2,\s*scoreError:/);
  assert.doesNotMatch(refresh, /phase:\s*0,\s*error: String\(s\.error\)/);
});

test('watchlist finalizes tickers missing from /api/scores response', () => {
  assert.match(dev, /function finalizeWatchlistAfterScores/);
  const refresh = dev.slice(dev.indexOf('function refreshDashboard'), dev.indexOf('// Initial load'));
  assert.match(refresh, /finalizeWatchlistAfterScores\(data\.scores/);
});

test('MSL phase-3 failures mark phase3Failed instead of silent return', () => {
  const fn = dev.slice(dev.indexOf('async function runMslPhase3'), dev.indexOf('function markMslPhase3Failed'));
  assert.match(fn, /markMslPhase3Failed\(ticker/);
});

test('MSL Your Trade box shows LEAPS compare summary visibly', () => {
  assert.match(dev, /leapsCompareVisible/);
  assert.match(dev, /class="yt-leaps-compare"/);
  const runMsl = dev.slice(dev.indexOf('async function runMsl('), dev.indexOf('// ═══', dev.indexOf('async function runMsl(') + 1));
  assert.match(runMsl, /mslTradeObj\.leapsCompareVisible\s*=\s*leapsCompareNote/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});