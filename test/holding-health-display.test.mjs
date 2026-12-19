import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scoreHoldingHealth, buildLauraVerdictLine, buildSafetyNetLine } from '../holding-health.mjs';

test('health display leads with Laura hold when no laura triggers', () => {
  const g = { strategy: 'MSL', symbol: 'TSLA', soldPutStrike: 300, expiry: '2028-12-15', legs: [] };
  const h = scoreHoldingHealth(g, { underlyingPrice: 350, mr: 0.45, dte: 700, alerts: [{ armed: true, symbol: 'TSLA' }] });
  assert.match(h.lauraLine, /Laura: Hold — no bottom signal/);
  assert.equal(h.mrGauge.signed, '+0.45');
});

test('safety line strips prefix', () => {
  const bucket = [{ kind: 'app', source: 'app', text: 'Safety net (app) — Price $148.20 is 7.4% below your $160 put' }];
  assert.equal(buildSafetyNetLine(bucket), 'Safety net: Price $148.20 is 7.4% below your $160 put');
});