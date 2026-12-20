import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { shouldPrefillGradeField } from '../analyzer-grade-prefill.mjs';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('shouldPrefillGradeField respects per-ticker edits', () => {
  const st = { ticker: 'GOOG', call: true, sold: false, bought: false };
  assert.equal(shouldPrefillGradeField(st, 'GOOG', 'call'), false);
  assert.equal(shouldPrefillGradeField(st, 'GOOG', 'sold'), true);
  assert.equal(shouldPrefillGradeField(st, 'NVDA', 'call'), true);
});

test('MSL Find Best handoff has Roll / Adjust only, not duplicate Grade Mine', () => {
  assert.doesNotMatch(dev, /openGradeMineFromResult/);
  assert.match(dev, /msl-handoff[\s\S]*openAdjustFromResult[\s\S]*Opens the roll calculator with/);
  assert.doesNotMatch(dev, /Opens Grade Mine or the roll calculator/);
});

test('Grade Mine toggle prefills from Find Best live pick', () => {
  assert.match(dev, /applyMslGradePrefillFromLive/);
  assert.match(dev, /if \(_mslLive && _mslLive\.ticker === t\) applyMslGradePrefillFromLive/);
  assert.match(dev, /applySynthGradePrefillFromLive/);
  assert.match(dev, /_synthLive = \{ ticker:/);
});