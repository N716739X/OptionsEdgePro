import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  evaluateShortCallCoverage,
  buildSlMslLongCallLegIds,
  shortCallCoverageCritLabel,
} from '../short-call-coverage.mjs';

function leg(id, symbol, type, units, opt) {
  return {
    id,
    accountId: 'a1',
    symbol,
    qty: Math.abs(units),
    units,
    type,
    option: opt || null,
  };
}

const SHORT = { shortStrike: 150, shortExpiry: '2026-03-20' };

test('300 shares covers one proposed short call', () => {
  const holdings = [leg('s', 'MRVL', 'stock', 300, null)];
  const out = evaluateShortCallCoverage(holdings, { ticker: 'MRVL', ...SHORT });
  assert.equal(out.status, 'covered');
  assert.match(out.primaryLine, /300 MRVL shares.*3 collar/);
});

test('qualifying SL long call covers when strike and expiry match rules', () => {
  const holdings = [
    leg('c', 'MRVL', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
    leg('p', 'MRVL', 'option', -1, { strike: 140, expiry: '2029-01-19', right: 'put' }),
  ];
  const ids = buildSlMslLongCallLegIds(holdings);
  const out = evaluateShortCallCoverage(holdings, {
    ticker: 'MRVL',
    ...SHORT,
    slLegIds: ids.sl,
    mslLegIds: ids.msl,
  });
  assert.equal(out.status, 'covered');
  assert.match(out.primaryLine, /SL leg/);
  assert.ok(out.assignmentNote);
});

test('MSL long call tagged in summary', () => {
  const holdings = [
    leg('c', 'MRVL', 'option', 1, { strike: 120, expiry: '2029-06-21', right: 'call' }),
    leg('sp', 'MRVL', 'option', -1, { strike: 140, expiry: '2029-06-21', right: 'put' }),
    leg('bp', 'MRVL', 'option', 1, { strike: 110, expiry: '2029-06-21', right: 'put' }),
  ];
  const ids = buildSlMslLongCallLegIds(holdings);
  const out = evaluateShortCallCoverage(holdings, {
    ticker: 'MRVL',
    shortStrike: 150,
    shortExpiry: '2026-03-20',
    mslLegIds: ids.msl,
    slLegIds: ids.sl,
  });
  assert.equal(out.status, 'covered');
  assert.match(out.primaryLine, /MSL leg/);
});

test('long call strike above short call does not cover', () => {
  const holdings = [
    leg('c', 'MRVL', 'option', 1, { strike: 160, expiry: '2029-01-19', right: 'call' }),
  ];
  const out = evaluateShortCallCoverage(holdings, { ticker: 'MRVL', ...SHORT });
  assert.equal(out.status, 'uncovered');
  assert.match(out.qualifyHint, /strike ≤ 150/);
});

test('long call expiring before short call does not cover', () => {
  const holdings = [
    leg('c', 'MRVL', 'option', 1, { strike: 140, expiry: '2026-01-16', right: 'call' }),
  ];
  const out = evaluateShortCallCoverage(holdings, { ticker: 'MRVL', ...SHORT });
  assert.equal(out.status, 'uncovered');
});

test('existing short call consumes long call before proposed short is evaluated', () => {
  const holdings = [
    leg('c', 'MRVL', 'option', 1, { strike: 140, expiry: '2029-01-19', right: 'call' }),
    leg('sc', 'MRVL', 'option', -1, { strike: 145, expiry: '2026-02-20', right: 'call' }),
  ];
  const out = evaluateShortCallCoverage(holdings, { ticker: 'MRVL', ...SHORT });
  assert.equal(out.status, 'uncovered');
});

test('no holdings for ticker is uncovered', () => {
  const out = evaluateShortCallCoverage([], { ticker: 'MRVL', ...SHORT });
  assert.equal(out.status, 'uncovered');
});

test('unavailable label keeps legacy copy', () => {
  const row = shortCallCoverageCritLabel({ status: 'unavailable' });
  assert.match(row.labelHtml, /can't see your shares/);
});

test('collar and CC analyzers use brokerage holdings coverage row', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.match(dev, /resolveAnalyzerShortCallCoverage/);
  assert.match(dev, /shortCallCoverageCritRowHtml\(resolveAnalyzerShortCallCoverage\(ticker, cap, expiry\), 'collar'\)/);
  assert.match(dev, /shortCallCoverageCritRowHtml\(resolveAnalyzerShortCallCoverage\(ticker, ticketStrike, bestExpiry\), 'cc'\)/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});