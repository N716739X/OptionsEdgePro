import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { reorderWatchlistTickers } from '../watchlist-reorder.mjs';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('watchlist strip defers re-render during drag', () => {
  assert.match(html, /if \(_stripDragActive \|\| _stripChipPointerDown\) \{ _stripPendingRender = true; return; \}/);
  assert.match(html, /function reorderWatchlistTicker\(/);
  assert.match(html, /function reorderWatchlistTickers\(/);
  assert.match(html, /strip\._owpStripDnD/);
  assert.match(html, /\.strip-drop-indicator/);
});

test('desktop mouse uses HTML5 DnD only (pointer capture blocked drop)', () => {
  const move = html.slice(html.indexOf('function _stripOnPointerMove'), html.indexOf('function _stripOnPointerUp'));
  assert.match(move, /ev\.pointerType === 'mouse'\) return/);
  assert.doesNotMatch(move, /_stripBeginPointerDrag\(_stripPointer\.ticker, ev\.pointerId\)/);
});

test('pointerup during HTML5 mouse drag does not clear _dragTicker before drop', () => {
  const fn = html.slice(html.indexOf('function _stripOnPointerUp'), html.indexOf('function bestDashboardStrategy'));
  assert.match(fn, /ev\.pointerType === 'mouse' && _stripDragActive && _dragTicker/);
  assert.match(fn, /Do not clear _dragTicker/);
});

test('dragend commits when drop event is missed', () => {
  assert.match(html, /function stripDragEnd\(ev\)/);
  assert.match(html, /if \(_dragTicker && !_stripReorderCommitted\)/);
  assert.match(html, /_stripReorderCommitted = true/);
});

test('reorderWatchlistTickers splices like the strip handler', () => {
  const a = reorderWatchlistTickers(['A', 'B', 'C', 'D'], 'D', 1);
  assert.equal(a.changed, true);
  assert.deepEqual(a.tickers, ['A', 'D', 'B', 'C']);
  const noop = reorderWatchlistTickers(['A', 'B'], 'B', 2);
  assert.equal(noop.changed, false);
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