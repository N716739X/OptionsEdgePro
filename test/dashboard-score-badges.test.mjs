import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  dashboardStrategyErrorBadge,
  normalizeDashboardErrorLabel,
  normalizeLeapsChainErrorLabel,
} from '../dashboard-score-badges.mjs';

test('normalizeDashboardErrorLabel maps timeout and chain errors', () => {
  assert.equal(normalizeDashboardErrorLabel('Scoring timed out for MU'), 'Scoring timed out');
  assert.equal(normalizeDashboardErrorLabel('Could not load option chains.'), 'No option chain data');
});

test('CSP/CC ignore LEAPS-only chain failures', () => {
  const d = {
    loading: false,
    phase: 2,
    price: 742,
    mslChainError: 'No LEAPS chain data',
    phase3Failed: true,
  };
  assert.equal(dashboardStrategyErrorBadge(d, 'put'), null);
  assert.equal(dashboardStrategyErrorBadge(d, 'cc'), null);
  assert.equal(dashboardStrategyErrorBadge(d, 'msl'), 'No LEAPS chain data');
});

test('scoreError shows on income strategies', () => {
  const d = { loading: false, phase: 2, scoreError: 'Scoring timed out for MU', price: null };
  assert.equal(dashboardStrategyErrorBadge(d, 'put'), 'Scoring timed out');
  assert.equal(dashboardStrategyErrorBadge(d, 'cc'), 'Scoring timed out');
  assert.equal(dashboardStrategyErrorBadge(d, 'msl'), 'Scoring timed out');
});

test('normalizeLeapsChainErrorLabel stays LEAPS-specific', () => {
  assert.equal(normalizeLeapsChainErrorLabel('pickLeaps: no chain'), 'No LEAPS chain data');
});

test('HTML uses strategy-aware dashboard score badges', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.match(dev, /dashScoreStrategyBadge/);
  assert.match(dev, /mslChainError/);
  assert.match(dev, /scoreError/);
});