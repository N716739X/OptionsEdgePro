import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  planAutoLauraAlertCreates,
  dismissLauraAlertFingerprint,
  loadDismissedLauraFingerprints,
  countLauraAlertsForGroup,
} from '../holding-laura-auto.mjs';

const TSLA_MSL = {
  strategy: 'MSL',
  symbol: 'TSLA',
  legs: [{ id: 'c1', units: 3, position: { id: 'c1', type: 'option', units: 3, option: { right: 'call' } } }],
};

test('planAutoLauraAlertCreates skips dismissed fingerprints', () => {
  const existing = [];
  const dismissed = new Set();
  const plan = planAutoLauraAlertCreates([TSLA_MSL], existing, dismissed);
  assert.ok(plan.length > 0);
  const fp = plan[0].fingerprint;
  dismissLauraAlertFingerprint({ getItem() { return null; }, setItem() {} }, fp);
  const store = { data: {}, getItem(k) { return this.data[k] || null; }, setItem(k, v) { this.data[k] = v; } };
  dismissLauraAlertFingerprint(store, fp);
  const dismissed2 = loadDismissedLauraFingerprints(store);
  const plan2 = planAutoLauraAlertCreates([TSLA_MSL], existing, dismissed2);
  assert.ok(!plan2.some((p) => p.fingerprint === fp));
});

test('countLauraAlertsForGroup counts laura-kind presets', () => {
  const n = countLauraAlertsForGroup(TSLA_MSL, [
    { type: 'mr_minus_2', symbol: 'TSLA', positionId: null, params: {}, armed: true },
  ]);
  assert.ok(n.active >= 1);
  assert.ok(n.total >= 1);
});