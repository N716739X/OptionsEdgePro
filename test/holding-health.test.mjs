import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  HEALTH_RULES,
  scoreHoldingHealth,
  scorePositionHealth,
  levelFromHealthScore,
  putCushionStrikeForGroup,
} from '../holding-health.mjs';

test('level boundaries use HEALTH_RULES', () => {
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.goodMin.value), 'good');
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.goodMin.value - 1), 'watch');
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.watchMin.value), 'watch');
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.watchMin.value - 1), 'act');
});

test('Collar put cushion uses long put floor', () => {
  assert.equal(putCushionStrikeForGroup({ strategy: 'Collar', putStrike: 95 }), 95);
});

test('CSP: wide cushion and long DTE stays good', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 170, expiry: '2026-08-18', legs: [] };
  const h = scoreHoldingHealth(g, {
    underlyingPrice: 200,
    mr: 0,
    dte: 120,
    alerts: [{ type: 'mr_minus_2', symbol: 'AAPL', armed: true }],
  });
  assert.equal(h.level, 'good');
  assert.ok(h.score >= HEALTH_RULES.levels.goodMin.value);
});

test('CSP: spot below short put is act', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 170, expiry: '2026-04-18', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 165, mr: 0, dte: 30, alerts: [] });
  assert.equal(h.level, 'act');
  assert.match(h.reasons[0], /Safety net \(app\) — Price is below your put strike/);
});

test('CSP: thin cushion triggers watch', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 100, expiry: '2026-06-01', legs: [] };
  const h = scoreHoldingHealth(g, {
    underlyingPrice: 104,
    mr: 0,
    dte: 60,
    alerts: [{ armed: true, symbol: 'AAPL', type: 'x' }],
  });
  assert.ok(h.score < HEALTH_RULES.levels.goodMin.value);
  assert.ok(h.reasons.some((r) => /Safety net \(app\) —/.test(r) && /put strike/.test(r)));
});

test('CC: spot above call is act', () => {
  const g = { strategy: 'CC', symbol: 'AAPL', callStrike: 200, expiry: '2026-05-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 205, mr: 0, dte: 45, alerts: [] });
  assert.equal(h.level, 'act');
});

test('income DTE: 7 days stresses score', () => {
  const g = { strategy: 'CC', symbol: 'AAPL', callStrike: 250, expiry: '2026-05-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 190, mr: 0, dte: 7, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.score < HEALTH_RULES.levels.goodMin.value);
  assert.ok(h.reasons.some((r) => /Only 7 days/.test(r)));
});

test('SL LEAPS DTE 90 uses app safety only', () => {
  const g = { strategy: 'SL', symbol: 'AAPL', strike: 200, expiry: '2027-01-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 250, mr: 0, dte: 85, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Safety net \(app\) —/.test(r) && /LEAPS/.test(r)));
  assert.ok(!h.reasons.some((r) => /Laura rule/.test(r)));
});

test('MSL Laura roll window labels Laura rule', () => {
  const g = { strategy: 'MSL', symbol: 'TSLA', soldPutStrike: 300, expiry: '2028-12-15', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 350, mr: -2.5, dte: 700, alerts: [{ armed: true, symbol: 'TSLA' }] });
  assert.ok(h.reasons.some((r) => /Laura rule — Roll window is open/.test(r)));
});

test('CSP MR -2 labels Laura rule', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 150, expiry: '2026-08-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 180, mr: -2.1, dte: 90, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Laura rule — MR is at or below −2/.test(r)));
});

test('Collar at cap labels Laura rule', () => {
  const g = { strategy: 'Collar', symbol: 'AAPL', callStrike: 200, putStrike: 180, expiry: '2026-06-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 201, mr: 0, dte: 60, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Laura rule — Price is at or above your collar cap/.test(r)));
});

test('missing price is neutral (not act alone)', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 170, expiry: '2026-04-18', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: null, mr: 0, dte: 30, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Price data unavailable/.test(r)));
  assert.notEqual(h.level, 'act');
});

test('no alerts penalty', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 150, expiry: '2026-12-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 200, mr: 0, dte: 120, alerts: [] });
  assert.ok(h.reasons.some((r) => /No alerts set/.test(r)));
});

test('P&L loss >50%', () => {
  const leg = { position: { type: 'option', units: 1, price: 1, avgCost: 10, openPnl: -900 }, units: 1 };
  const g = { strategy: 'SL', symbol: 'AAPL', strike: 200, expiry: '2027-01-01', legs: [leg] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 250, mr: 0, dte: 400, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /more than half/.test(r)));
});

test('stock position uses P&L only', () => {
  const pos = { id: 's1', type: 'stock', symbol: 'AAPL', units: 10, price: 150, avgCost: 100, openPnl: 500 };
  const h = scorePositionHealth(pos, { alerts: [{ armed: true, symbol: 'AAPL', positionId: 's1' }] });
  assert.equal(h.level, 'good');
});