import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  HEALTH_RULES,
  scoreHoldingHealth,
  scorePositionHealth,
  levelFromHealthScore,
  putCushionStrikeForGroup,
  shortOptionCreditMetrics,
  bottomSignalOpen,
} from '../holding-health.mjs';

test('level boundaries use HEALTH_RULES', () => {
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.goodMin.value), 'good');
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.goodMin.value - 1), 'watch');
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.watchMin.value), 'watch');
  assert.equal(levelFromHealthScore(HEALTH_RULES.levels.watchMin.value - 1), 'act');
});

test('short option credit metrics', () => {
  const m = shortOptionCreditMetrics({ type: 'option', units: -1, avgCost: 5, price: 0.5 });
  assert.ok(m.profitPctOfMax >= 80);
  assert.ok(m.markPctOfCredit <= 20);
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
});

test('CSP: MR <= -2 is not penalized', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 150, expiry: '2026-08-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 180, mr: -2.1, dte: 90, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(!h.reasons.some((r) => /Laura rule —.*MR/.test(r)));
});

test('CSP: Laura take profit when mark is tiny vs credit', () => {
  const g = {
    strategy: 'CSP',
    symbol: 'AAPL',
    strike: 150,
    expiry: '2026-12-01',
    legs: [{
      units: -1,
      position: { type: 'option', option: { right: 'put' }, units: -1, avgCost: 4, price: 0.4 },
    }],
  };
  const h = scoreHoldingHealth(g, { underlyingPrice: 200, mr: 0, dte: 90, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.lauraLine && /Laura: Take profit/.test(h.lauraLine));
});

test('CSP: spot below short put is act (safety net) with numbers', () => {
  const g = { strategy: 'CSP', symbol: 'SKHY', strike: 160, expiry: '2026-04-18', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 148.2, mr: 0, dte: 30, alerts: [] });
  assert.equal(h.level, 'act');
  assert.match(h.reasons[0], /Safety net \(app\) — Price \$148\.20 is .* below your \$160 put/);
});

test('income DTE is safety net only', () => {
  const g = { strategy: 'CC', symbol: 'AAPL', callStrike: 250, expiry: '2026-05-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 190, mr: 0, dte: 7, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Safety net \(app\) — Only 7 days/.test(r)));
  assert.ok(!h.reasons.some((r) => /Laura rule —.*DTE/.test(r)));
});

test('SL: DTE 90 is app safety only; bottom signal is Laura watch', () => {
  const g = { strategy: 'SL', symbol: 'AAPL', strike: 200, expiry: '2027-01-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 250, mr: -2.2, dte: 85, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Safety net \(app\) —.*LEAPS/.test(r)));
  assert.ok(h.reasons.some((r) => /Laura rule — Bottom signal — consider rolling the call down/.test(r)));
});

test('SL: no 120-day watch tier', () => {
  const g = { strategy: 'SL', symbol: 'AAPL', strike: 200, expiry: '2027-01-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 250, mr: 0, dte: 100, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(!h.reasons.some((r) => /approaching review/.test(r)));
});

test('MSL Laura bottom signal message', () => {
  const g = { strategy: 'MSL', symbol: 'TSLA', soldPutStrike: 300, expiry: '2028-12-15', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 350, mr: -2.5, dte: 700, alerts: [{ armed: true, symbol: 'TSLA' }] });
  assert.match(h.lauraLine, /Laura: Bottom signal — roll long call down/);
});

test('bottomSignalOpen honors buy divergence', () => {
  assert.equal(bottomSignalOpen({ buyDivConfirmed: true }, HEALTH_RULES.SL.lauraBottomSignal), true);
});

test('CC breakeven Laura act', () => {
  const g = {
    strategy: 'CC',
    symbol: 'AAPL',
    callStrike: 200,
    expiry: '2026-06-01',
    legs: [{
      units: -1,
      position: { type: 'option', option: { right: 'call' }, units: -1, avgCost: 3, price: 1 },
    }],
  };
  const h = scoreHoldingHealth(g, { underlyingPrice: 204, mr: 0, dte: 60, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Laura rule — Price \$204 is at\/above breakeven/.test(r)));
});

test('CC MR +2 is informational only', () => {
  const g = { strategy: 'CC', symbol: 'AAPL', callStrike: 250, expiry: '2026-12-01', legs: [] };
  const withMr = scoreHoldingHealth(g, { underlyingPrice: 180, mr: 2.5, dte: 90, alerts: [{ armed: true, symbol: 'AAPL' }] });
  const withoutMr = scoreHoldingHealth(g, { underlyingPrice: 180, mr: 0, dte: 90, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.equal(withMr.score, withoutMr.score);
  assert.ok(withMr.reasons.some((r) => /hold the short call/.test(r)));
});

test('Collar through cap Laura act with price', () => {
  const g = { strategy: 'Collar', symbol: 'AAPL', callStrike: 200, putStrike: 180, expiry: '2026-06-01', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 201, mr: 0, dte: 60, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Laura rule — Through the cap — price \$201 at\/above \$200 call/.test(r)));
});

test('missing price is neutral (not act alone)', () => {
  const g = { strategy: 'CSP', symbol: 'AAPL', strike: 170, expiry: '2026-04-18', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: null, mr: 0, dte: 30, alerts: [{ armed: true, symbol: 'AAPL' }] });
  assert.ok(h.reasons.some((r) => /Price data unavailable/.test(r)));
  assert.notEqual(h.level, 'act');
});

test('stock position is ungraded shares line (not Laura health)', () => {
  const pos = { id: 's1', type: 'stock', symbol: 'AAPL', units: 10, price: 150, avgCost: 100, openPnl: 500 };
  const h = scorePositionHealth(pos, {
    alerts: [{ armed: true, symbol: 'AAPL', positionId: 's1' }],
    mrApiSignal: { mr_value: 0.5, source: 'webhook', updated_at: Date.now() - 3600000 },
  });
  assert.equal(h.ungraded, true);
  assert.match(h.primaryLine, /Shares — MR \+0\.50/);
});