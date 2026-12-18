import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('buildChainTable uses explicit ticket strike for star row', () => {
  assert.match(html, /function chainRowIdxByStrike\(/);
  assert.match(html, /highlightStrike/);
  const buildFn = html.slice(html.indexOf('function buildChainTable'), html.indexOf('// PUT ANALYZER'));
  assert.match(buildFn, /ticketStrike != null/);
  assert.match(buildFn, /chainRowIdxByStrike\(rows, ticketStrike\)/);
});

test('CC and CSP pass YOUR TRADE strike into chain collapse tables', () => {
  const runCc = html.slice(html.indexOf('async function runCC'), html.indexOf('// COLLAR ANALYZER'));
  const runPut = html.slice(html.indexOf('async function runPut'), html.indexOf('// CC ANALYZER'));
  assert.match(runCc, /buildChainTable\(chain,\s*0\.20,\s*pd\.price,\s*false,\s*false,\s*false,\s*ticketStrike\)/);
  assert.match(runPut, /buildChainTable\(chain,\s*targetDelta,\s*pd\.price,\s*true,\s*false,\s*false,\s*bestStrike\)/);
});

test('SL leg chains star the ticket strike row', () => {
  const fn = html.slice(html.indexOf('function synthLegChainHtml'), html.indexOf('// ===== Synthetic Long'));
  assert.match(fn, /chainLegIdx\(chain, highlightStrike\)/);
  assert.match(fn, /isTicket \? '<span class="star">★<\/span>'/);
});

test('index.html matches marketwatch-dev.html', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});