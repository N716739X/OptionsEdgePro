import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  maxListedDte,
  noLeapsAvailabilityMessage,
  SYNTH_LEAPS_MIN_DTE,
} from '../leaps-expiry-compare.mjs';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('noLeapsAvailabilityMessage explains short LEAPS list (ALAB-style)', () => {
  const msg = noLeapsAvailabilityMessage(SYNTH_LEAPS_MIN_DTE, 320);
  assert.match(msg, /No LEAPS ≥ 366 DTE/);
  assert.match(msg, /320d/);
});

test('maxListedDte returns furthest expiration', () => {
  const dteFromStr = (exp) => ({ '2027-06-18': 320, '2027-10-15': 410 }[exp]);
  const max = maxListedDte(['2027-06-18', '2027-10-15'], dteFromStr, new Date());
  assert.equal(max, 410);
});

test('Synth phase-3 marks failures instead of silent return', () => {
  const fn = dev.slice(dev.indexOf('async function runSynthPhase3'), dev.indexOf('async function runMslPhase3'));
  assert.match(fn, /markSynthPhase3Failed\(ticker, leapsPick\.error\)/);
  assert.match(fn, /markSynthPhase3Failed\(ticker.*same-strike/s);
  assert.match(fn, /catch\(e\)[\s\S]*markSynthPhase3Failed/);
});

test('pickLeapsExpiryChains returns explicit error when no LEAPS qualify', () => {
  const pick = dev.slice(dev.indexOf('async function pickLeapsExpiryChains'), dev.indexOf('function pickLeapsFallbackExpiry'));
  assert.match(pick, /noLeapsAvailabilityMessageFront/);
  assert.doesNotMatch(pick, /if \(!top2\.length\) return null/);
});

test('applyServerScores surfaces worker synthLeapsUnavailable on the card', () => {
  const apply = dev.slice(dev.indexOf('function applyServerScores'), dev.indexOf('function showIvDebug'));
  assert.match(apply, /synthLeapsUnavailable/);
  assert.match(apply, /synthChainError/);
});

test('criteria pill rows use uniform height class on dashboard cards', () => {
  const build = dev.slice(dev.indexOf('function buildColCard'), dev.indexOf('function byGradeSort'));
  assert.match(build, /criteria-pills-uniform/);
  assert.match(dev, /\.criteria-row\.criteria-pills-uniform \.mini-box/);
  assert.match(dev, /mr-at-support-corner/);
  assert.match(dev, /function mbMrDepth[\s\S]*mr-at-support-corner/);
});