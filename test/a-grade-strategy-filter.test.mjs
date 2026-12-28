import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  A_GRADE_STRATEGY_OPTIONS,
  allAGradeStrategyIds,
  hasAnyAlertStrategySelected,
  isAlertStrategyEnabled,
  normalizeStrategiesForStorage,
  parseStrategiesJson,
  resolveAlertStrategyId,
  validateStrategiesArray,
} from '../a-grade-strategy-filter.mjs';

test('allAGradeStrategyIds matches options list', () => {
  assert.equal(allAGradeStrategyIds().length, A_GRADE_STRATEGY_OPTIONS.length);
});

test('isAlertStrategyEnabled treats null as all strategies', () => {
  assert.equal(isAlertStrategyEnabled(null, 'msl'), true);
  assert.equal(isAlertStrategyEnabled(null, 'holding|Collar'), true);
});

test('isAlertStrategyEnabled filters empty selection', () => {
  assert.equal(isAlertStrategyEnabled([], 'msl'), false);
  assert.equal(hasAnyAlertStrategySelected([]), false);
});

test('isAlertStrategyEnabled honors subset', () => {
  const sel = ['msl', 'holding|Collar'];
  assert.equal(isAlertStrategyEnabled(sel, 'msl'), true);
  assert.equal(isAlertStrategyEnabled(sel, 'cc'), false);
  assert.equal(isAlertStrategyEnabled(sel, 'holding|Collar'), true);
});

test('normalizeStrategiesForStorage collapses full set to null', () => {
  const all = allAGradeStrategyIds();
  assert.equal(normalizeStrategiesForStorage(all), null);
});

test('resolveAlertStrategyId maps holdings badge', () => {
  assert.equal(
    resolveAlertStrategyId({ strategyKey: 'holding|abc', holdingBadge: 'Collar' }),
    'holding|Collar',
  );
  assert.equal(resolveAlertStrategyId({ strategyKey: 'put|income' }), 'put|income');
});

test('validateStrategiesArray rejects unknown ids', () => {
  const bad = validateStrategiesArray(['msl', 'bogus']);
  assert.equal(bad.ok, false);
  const ok = validateStrategiesArray(['msl', 'holding|Collar']);
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.strategies, ['msl', 'holding|Collar']);
});

test('parseStrategiesJson accepts null and JSON string', () => {
  assert.deepEqual(parseStrategiesJson(null).strategies, null);
  const j = parseStrategiesJson('["msl"]');
  assert.equal(j.ok, true);
  assert.deepEqual(j.strategies, ['msl']);
});