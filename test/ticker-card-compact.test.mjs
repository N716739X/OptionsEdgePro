import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('strategy-tab watchlist uses responsive grid and compact card markup', () => {
  assert.match(dev, /\.mini-rankings-cards\s*\{[^}]*grid-template-columns:\s*repeat\(3/);
  assert.match(dev, /function buildColCard\([^)]*compact\)/);
  assert.match(dev, /col-card-compact/);
  assert.match(dev, /grade-score-badge/);
  assert.match(dev, /function strategyShortLabel\(/);
});

test('compact cards merge Watch + WAIT FOR MR and fold score into grade badge', () => {
  const fn = dev.slice(dev.indexOf('function buildColCard'), dev.indexOf('// Sort by the same MR-aware letter'));
  const mini = dev.slice(dev.indexOf('function buildMiniRankings'), dev.indexOf('function renderMiniRankings'));
  assert.match(fn, /mergedWaitMr/);
  assert.match(fn, /gradeCombo/);
  assert.match(mini, /buildColCard\(t, d, strategy, undefined, false, true\)/);
  const compact = fn.slice(fn.indexOf('if (compact)'));
  assert.doesNotMatch(compact, /mrFooterHtml/);
  assert.doesNotMatch(compact, /badge-score/);
});

test('mini rankings shows top 6 after byGradeSort, not full watchlist', () => {
  const block = dev.slice(dev.indexOf('function buildMiniRankings'), dev.indexOf('function renderMiniRankings'));
  assert.match(block, /Watchlist ·/);
  assert.match(block, /sorted\.slice\(0,\s*6\)/);
  assert.doesNotMatch(block, /sorted\.map\(function\(t\)/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});