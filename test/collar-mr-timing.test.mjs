import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  COLLAR_MR_MIN,
  collarMrTimingLineText,
  collarScoreSummary,
  evaluateCollarMrTiming,
  formatCollarMrDisplay,
} from '../collar-mr-timing.mjs';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('formatCollarMrDisplay matches header-style +0.65', () => {
  assert.equal(formatCollarMrDisplay(0.65), '+0.65');
  assert.equal(formatCollarMrDisplay(-2), '-2.00');
});

test('evaluateCollarMrTiming: fresh below trigger is amber, no manual override path', () => {
  const s = evaluateCollarMrTiming({ mr: 0.65, mrStale: false, manualConfirmed: true });
  assert.equal(s.allowManual, false);
  assert.equal(s.badgePass, false);
  assert.equal(s.tone, 'not_met');
});

test('evaluateCollarMrTiming: fresh at +2 passes automatically', () => {
  const s = evaluateCollarMrTiming({ mr: 2.1, mrStale: false, manualConfirmed: false });
  assert.equal(s.badgePass, true);
  assert.equal(s.autoMet, true);
});

test('evaluateCollarMrTiming: stale allows manual confirm only', () => {
  assert.equal(evaluateCollarMrTiming({ mr: 2.5, mrStale: true, manualConfirmed: false }).badgePass, false);
  assert.equal(evaluateCollarMrTiming({ mr: 2.5, mrStale: true, manualConfirmed: true }).badgePass, true);
});

test('evaluateCollarMrTiming: missing MR allows manual', () => {
  const s = evaluateCollarMrTiming({ mr: null, mrStale: false, manualConfirmed: false });
  assert.equal(s.allowManual, true);
  assert.equal(s.badgePass, false);
});

test('collarMrTimingLineText uses ticker and extended hours wording', () => {
  const line = collarMrTimingLineText({
    ticker: 'pltr',
    mr: 0.65,
    mrStale: false,
    ageStr: '33m ago',
    mode: 'hedge',
  });
  assert.match(line, /PLTR MR \+0\.65/);
  assert.match(line, /needs \+2 or higher \(4h, extended hours\)/);
  assert.match(line, /33m ago/);
  assert.doesNotMatch(line, /ETH/i);
});

test('collarScoreSummary: 3/3 without timing is wait message not Strong setup', () => {
  const sum = collarScoreSummary({ score: 3, total: 3, structureTimingMet: false });
  assert.match(sum.word, /Good structure — wait for MR \+2/);
  assert.doesNotMatch(sum.word, /Strong setup/);
});

test('collarScoreSummary: 3/3 with timing is Strong setup', () => {
  const sum = collarScoreSummary({ score: 3, total: 3, structureTimingMet: true });
  assert.match(sum.word, /Strong setup/);
});

test('HTML wires collar MR timing helpers', () => {
  assert.match(html, /function collarMrTimingRow\(/);
  assert.match(html, /collarScoreSummaryHtml\(/);
  assert.match(html, /evaluateCollarMrTimingFront\(/);
});

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});