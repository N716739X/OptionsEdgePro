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
  const marker = '<h3>Covered Call — Score</h3><div class="criteria-list">';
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