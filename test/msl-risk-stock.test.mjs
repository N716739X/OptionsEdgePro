import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  evaluateRiskVsStockPct,
  mslRiskBePass,
  riskVsStockAmberMessage,
  riskVsStockPctFromRiskPerShare,
} from '../msl-risk-stock.mjs';

test('risk vs stock tiers: ≤50 pass, 50–55 amber pass, >55 fail', () => {
  assert.deepEqual(evaluateRiskVsStockPct(48), { pass: true, amber: false });
  assert.deepEqual(evaluateRiskVsStockPct(50), { pass: true, amber: false });
  assert.deepEqual(evaluateRiskVsStockPct(53), { pass: true, amber: true });
  assert.deepEqual(evaluateRiskVsStockPct(55), { pass: true, amber: true });
  assert.deepEqual(evaluateRiskVsStockPct(56), { pass: false, amber: false });
});

test('amber message text', () => {
  assert.equal(riskVsStockAmberMessage(53), "Risk 53% of stock, slightly over Laura's ~50% target");
});

test('mslRiskBePass keeps breakeven gate', () => {
  assert.equal(mslRiskBePass(53, true), true);
  assert.equal(mslRiskBePass(53, false), false);
  assert.equal(mslRiskBePass(56, true), false);
});

test('riskVsStockPctFromRiskPerShare', () => {
  assert.equal(riskVsStockPctFromRiskPerShare(53.5, 100), 53.5);
});