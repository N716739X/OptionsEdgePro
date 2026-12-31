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

test('MSL strike chart tables use full-width leaps-table-wrap and shared 7-column grid', () => {
  const msl = runMslHtmlSlice();
  assert.match(dev, /table\.msl-strike-grid/);
  assert.match(dev, /width:100%.*table-layout:fixed/s);
  assert.match(msl, /mslStrikeCols7/);
  assert.match(msl, /leaps-table-wrap"><table class="msl-strike-grid"/);
  assert.doesNotMatch(msl, /msl-strike-table-wrap/);
  assert.doesNotMatch(msl, /msl-strike-chart-table/);
});

test('Short Put strike chart matches 7-column layout with put intrinsic/extrinsic', () => {
  const msl = runMslHtmlSlice();
  assert.match(msl, /Short Put \(ATM Anchor\)[\s\S]*?<th>Intrinsic<\/th><th>Extrinsic<\/th><th>Dist from Price<\/th>/);
  assert.match(msl, /Math\.max\(0, sStr - pd\.price\)/);
  assert.match(msl, /sMd - sIntr/);
});

test('MSL leg chain tables show Mid/Δ/OI without Bid/Ask and ~5 rows around pick', () => {
  const msl = runMslHtmlSlice();
  assert.match(msl, /Deep ITM Calls[\s\S]*?<th>Strike<\/th><th>Mid<\/th><th>Δ<\/th><th>OI<\/th>/);
  assert.match(msl, /Short Put \(ATM Anchor\)[\s\S]*?<th>Strike<\/th><th>Mid<\/th><th>Δ<\/th><th>OI<\/th>/);
  assert.match(msl, /Bull Put Spread Strikes[\s\S]*?<th>Lower Strike<\/th><th>Mid<\/th><th>Δ<\/th><th>OI<\/th>/);
  assert.doesNotMatch(msl, /mslChainsHtml[\s\S]*?<th>Bid<\/th><th>Ask<\/th>/);
  assert.match(msl, /recCallPos - 2[\s\S]*recCallPos \+ 3/);
  assert.match(msl, /soldPutIdx - 2[\s\S]*soldPutIdx \+ 3/);
  assert.match(msl, /recPutPos - 2[\s\S]*recPutPos \+ 3/);
  assert.match(msl, /oiSpan\(cOi\)/);
  assert.match(msl, /oiSpan\(sOi\)/);
  assert.match(msl, /oiSpan\(pOi\)/);
});

test('MSL suggestions condense: folded UI, merged thin OI, no MR approaching', () => {
  const msl = runMslHtmlSlice();
  assert.match(msl, /renderGroupedSuggestionsMsl\(suggWarn, suggGood\)/);
  assert.match(dev, /function renderGroupedSuggestionsMsl\(/);
  assert.match(msl, /<strong>Thin OI:<\/strong>.*use limit orders at the mid/);
  assert.doesNotMatch(msl, /MR approaching/);
  assert.doesNotMatch(msl, /Low call liquidity/);
  assert.doesNotMatch(msl, /Low sold-put liquidity/);
  assert.doesNotMatch(msl, /Low bought-put liquidity/);
  assert.match(msl, /Untradeable ITM call/);
  assert.match(dev, /class="sugg-fold"/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});