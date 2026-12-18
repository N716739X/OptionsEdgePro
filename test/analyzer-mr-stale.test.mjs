import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('analyzers share stale-MR helpers and wire them into CC, CSP, Synth, MSL scorecards', () => {
  assert.match(dev, /function analyzerMrCtx\(/);
  assert.match(dev, /function pushMrStaleAnalyzerNeed\(/);
  assert.match(dev, /function formatMrCandleTimeFront\(/);
  assert.match(dev, /function mrStaleScorecardNoteHtml\(/);

  const runPut = dev.slice(dev.indexOf('async function runPut'), dev.indexOf('// CC ANALYZER'));
  assert.match(runPut, /analyzerMrCtx\(ticker, pd, 'put'/);
  assert.match(runPut, /mrCtxPut\.valStr/);
  assert.match(runPut, /pushMrStaleAnalyzerNeed\(suggWarnP, mrCtxPut/);
  assert.match(runPut, /mrCtxPut\.stale|pushMrStaleAnalyzerNeed\(suggWarnP, mrCtxPut/);

  const runCc = dev.slice(dev.indexOf('async function runCC'), dev.indexOf('// COLLAR ANALYZER'));
  assert.match(runCc, /analyzerMrCtx\(ticker, pd, 'cc'\)/);
  assert.match(runCc, /mrCtxCc\.valStr/);
  assert.match(runCc, /mrStaleCc/);
  assert.match(runCc, /mrCtxCc\.stale/);

  const runSynth = dev.slice(dev.indexOf('async function runSynth(forceTicker'), dev.indexOf('var _synthMode ='));
  assert.match(runSynth, /analyzerMrCtx\(ticker, pd, 'bull'\)/);
  assert.match(runSynth, /mrCtxSy\.valStr/);
  assert.match(runSynth, /mrCtxSy\.stale|pushMrStaleAnalyzerNeed\(suggWarn, mrCtxSy/);

  const runMsl = dev.slice(dev.indexOf('async function runMsl('), dev.indexOf('async function runMslAdjust'));
  assert.match(runMsl, /mrCtxMsl\.valStr/);
  assert.match(runMsl, /mrCtxMsl\.mrCaps/);
  assert.match(runMsl, /mrCtxMsl\.stale|pushMrStaleAnalyzerNeed\(suggWarn, mrCtxMsl/);

  const mslGrade = dev.slice(dev.indexOf('function mslComputeGrade'), dev.indexOf('// IV-Rank resolver'));
  assert.match(mslGrade, /analyzerMrCtx\(pd\.__mrTicker/);
});

test('stale MR suppresses MR-approaching watch hints in favor of pending need lines', () => {
  assert.match(dev, /pushMrStaleAnalyzerNeed\(suggWarnC, mrCtxCc/);
  assert.match(dev, /pushMrStaleAnalyzerNeed\(suggWarn, mrCtxMsl/);
  assert.match(dev, /pushMrStaleAnalyzerNeed\(suggWarn, mrCtxSy/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});