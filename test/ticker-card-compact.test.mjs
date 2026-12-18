import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('mini rankings show up to six watchlist cards with loading placeholders', () => {
  assert.match(html, /var MINI_RANKINGS_SLOTS = 6/);
  assert.match(html, /function buildMiniLoadingCard/);
  assert.match(html, /function scheduleMiniRankingsRefresh/);
  assert.match(html, /Watchlist · '/);
  assert.match(html, /function miniRankingReady/);
  assert.match(html, /function resolveMiniActiveTicker/);
  const buildFn = html.slice(html.indexOf('function buildMiniRankings'), html.indexOf('var _miniRankingsTimer'));
  assert.match(buildFn, /sorted\.slice\(0, slots\)/);
  assert.match(buildFn, /buildMiniLoadingCard\(pending\[pi\]\)/);
  assert.doesNotMatch(buildFn, /top3/);
});

test('mini rankings refresh when card data and dashboard scores update', () => {
  assert.match(html, /function updateCard\(ticker\)[\s\S]*?scheduleMiniRankingsRefresh\(\)/);
  const refresh = html.slice(html.indexOf('function refreshDashboard'), html.indexOf('// Initial load'));
  assert.match(refresh, /scheduleMiniRankingsRefresh\(\)/);
  assert.match(html, /RESTORE LAST TAB ON LOAD[\s\S]*scheduleMiniRankingsRefresh\(\)/);
});