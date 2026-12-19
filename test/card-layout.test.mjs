import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('strategy analyzers use Extras (not scored) divider after scored criteria', () => {
  assert.match(html, /score-extras-divider/);
  assert.match(html, /Extras \(not scored\)/);
  assert.match(html, /function scorecardListClose/);
  assert.match(html, /scorecardListClose\(ccExtras/);
  assert.match(html, /scorecardListClose\(mslExtras/);
});

test('CC scored criteria stay #1–#4 before extras block', () => {
  const marker = '<h3>Covered Calls — Score</h3><div class="criteria-list">';
  const start = html.indexOf(marker);
  const end = html.indexOf('scorecardListClose(ccExtras', start);
  const ccBlock = html.slice(start, end);
  assert.match(ccBlock, /critRow\(1,/);
  assert.match(ccBlock, /critRow\(4,/);
  const scoredOnly = ccBlock.slice(0, ccBlock.indexOf('var ccExtras'));
  assert.doesNotMatch(scoredOnly, /Up day/);
  assert.doesNotMatch(scoredOnly, /Perfection/);
  assert.match(ccBlock, /var ccExtras/);
  assert.ok(html.indexOf('scorecardListClose(ccExtras', start) > start);
});

test('CC position scenarios use ticket strike and premium', () => {
  const runCc = html.slice(html.indexOf('async function runCC'), html.indexOf('// COLLAR ANALYZER'));
  const scenStart = runCc.indexOf('Position Scenarios at Expiry (CC)');
  assert.ok(scenStart >= 0);
  const scen = runCc.slice(scenStart, runCc.indexOf('document.getElementById', scenStart));
  assert.match(scen, /ticketStrike !== null && ticketPremium !== null/);
  assert.match(scen, /Shares called away at ' \+ fmtDollar\(ticketStrike\)/);
  assert.doesNotMatch(scen, /futurePrice <= bestStrike/);
  assert.doesNotMatch(scen, /fmtDollar\(bestStrike\).*called away/);
});