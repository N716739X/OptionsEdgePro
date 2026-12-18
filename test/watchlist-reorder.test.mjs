import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('watchlist strip defers re-render during drag', () => {
  assert.match(html, /if \(_stripDragActive\) \{ _stripPendingRender = true; return; \}/);
  assert.match(html, /function reorderWatchlistTicker\(/);
  assert.match(html, /strip\._owpStripDnD/);
  assert.match(html, /\.strip-drop-indicator/);
});

test('watchlist order persists and survives tier merge', () => {
  assert.match(html, /function persistWatchlistOrder\(/);
  assert.match(html, /localStorage\.setItem\('owp-tickers'/);
  assert.match(html, /tickers = tickers\.filter\(function\(t\) \{ return IA11\.includes\(t\); \}\)/);
});

test('dashboard columns stay grade-sorted (watchlist order is strip and modal only)', () => {
  assert.match(html, /\|\| 'score'/);
  const colBlock = html.slice(html.indexOf('function renderColumns'), html.indexOf('// Render each column'));
  assert.match(colBlock, /putSorted\.sort\(byGradeSort\('put'\)\)/);
  assert.doesNotMatch(html, /function byWatchlistSort\(/);
});

test('tickers modal lists watchlist array order', () => {
  const fn = html.slice(html.indexOf('function renderTickerTags'), html.indexOf('function removeTicker'));
  assert.match(fn, /tickers\.forEach\(function\(t\)/);
  assert.doesNotMatch(fn, /IA11\.forEach\(function\(t\) \{\s*iaHtml/);
});