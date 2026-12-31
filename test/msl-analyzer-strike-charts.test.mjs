import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

function runMslHtmlSlice() {
  const start = dev.indexOf('async function runMsl(');
  const end = dev.indexOf('async function runMslAdjust');
  assert.ok(start > 0 && end > start);
  return dev.slice(start, end);
}

test('renderChainCollapse supports open-by-default details', () => {
  assert.match(dev, /function renderChainCollapse\(barLabel, expiry, dte, innerHtml, openByDefault\)/);
  assert.match(dev, /openByDefault \? ' open' : ''/);
});

test('MSL analyzer puts strike charts open under score box before suggestions', () => {
  const msl = runMslHtmlSlice();
  assert.match(msl, /renderChainCollapse\('Strike charts: call, sold put, bought put \(with OI\)'/);
  assert.doesNotMatch(msl, /renderChainCollapse\('Put chain', bestExpiry, dte, mslChainsHtml\)/);
  const scoreClose = msl.indexOf(") + '</div>';", msl.indexOf('scorecardListClose(mslExtras'));
  const strikeCharts = msl.indexOf("Strike charts: call, sold put, bought put (with OI)");
  const suggestions = msl.indexOf('// Contextual suggestions');
  assert.ok(scoreClose > 0 && strikeCharts > scoreClose, 'strike charts follow score box');
  assert.ok(suggestions > strikeCharts, 'suggestions follow strike charts');
  assert.match(msl, /mslChainsHtml, true\)/);
});

test('MSL leg chain tables include OI column headers', () => {
  const msl = runMslHtmlSlice();
  assert.match(msl, /Deep ITM Calls[\s\S]*?<th>OI<\/th>/);
  assert.match(msl, /Short Put \(ATM Anchor\)[\s\S]*?<th>OI<\/th>/);
  assert.match(msl, /Bull Put Spread Strikes[\s\S]*?<th>OI<\/th>/);
  assert.match(msl, /oiSpan\(cOi\)/);
  assert.match(msl, /oiSpan\(sOi\)/);
  assert.match(msl, /oiSpan\(pOi\)/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});