import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  isRetiredAutoHoldingAlert,
  isRetiredHoldingAlertFingerprint,
  purgeRetiredAutoHoldingAlertsDb,
} from '../holding-alerts-retired.mjs';
import { planAutoLauraAlertCreates } from '../holding-laura-auto.mjs';
import { holdingAlertFingerprint } from '../holding-manage.mjs';
import { evaluateHoldingAlert } from '../holding-alerts.mjs';

const TSLA_MSL = {
  strategy: 'MSL',
  symbol: 'TSLA',
  legs: [
    { id: 'sp', units: -1, position: { id: 'sp', type: 'option', units: -1, option: { right: 'put', strike: 240, expiry: '2028-01-01' } } },
    { id: 'lc', units: 1, position: { id: 'lc', type: 'option', units: 1, option: { right: 'call', strike: 400, expiry: '2028-01-01' } } },
  ],
};

test('retired auto holding alert fingerprints', () => {
  assert.equal(isRetiredAutoHoldingAlert({ type: 'option_dte', params: { days: 90 } }), true);
  assert.equal(isRetiredAutoHoldingAlert({ type: 'option_dte', params: { days: 21 } }), true);
  assert.equal(isRetiredAutoHoldingAlert({ type: 'option_near_strike_pct', params: { pct: 10 } }), true);
  assert.equal(isRetiredAutoHoldingAlert({ type: 'option_dte', params: { days: 7 } }), false);
  assert.equal(isRetiredAutoHoldingAlert({ type: 'option_near_strike_pct', params: { pct: 8 } }), false);
  assert.equal(isRetiredAutoHoldingAlert({ type: 'mr_minus_2', params: {} }), false);

  const fp90 = holdingAlertFingerprint({ type: 'option_dte', symbol: 'TSLA', positionId: 'x', params: { days: 90 } });
  assert.equal(isRetiredHoldingAlertFingerprint(fp90), true);
});

test('planAutoLauraAlertCreates does not offer retired types', () => {
  const plan = planAutoLauraAlertCreates([TSLA_MSL], [], new Set());
  assert.ok(plan.some((p) => p.body.type === 'mr_minus_2'));
  assert.ok(!plan.some((p) => isRetiredAutoHoldingAlert(p.body)));
});

test('evaluateHoldingAlert ignores retired rows', () => {
  const alert = { type: 'option_dte', symbol: 'TSLA', positionId: 'sp', params: { days: 21 }, armed: true };
  const ctx = {
    quotes: { TSLA: 300 },
    holdingsByPositionId: {
      sp: { type: 'option', units: -1, option: { expiry: '2026-01-01' } },
    },
  };
  assert.equal(evaluateHoldingAlert(alert, ctx), null);
});

test('purgeRetiredAutoHoldingAlertsDb removes matching rows', async () => {
  const store = [
    { id: 'a', user_id: 'u1', type: 'option_dte', params: '{"days":90}' },
    { id: 'b', user_id: 'u1', type: 'mr_minus_2', params: '{}' },
    { id: 'c', user_id: 'u2', type: 'option_near_strike_pct', params: '{"pct":10}' },
  ];
  const db = {
    prepare(sql) {
      return {
        bind(...args) {
          this._args = args;
          return this;
        },
        async all() {
          if (sql.includes('WHERE user_id')) {
            const uid = this._args[0];
            return { results: store.filter((r) => r.user_id === uid) };
          }
          return { results: [...store] };
        },
        async run() {
          const id = this._args[0];
          const i = store.findIndex((r) => r.id === id);
          if (i >= 0) store.splice(i, 1);
        },
      };
    },
  };
  await purgeRetiredAutoHoldingAlertsDb(db, 'u1');
  assert.equal(store.length, 2);
  assert.ok(store.some((r) => r.id === 'b'));
  assert.ok(store.some((r) => r.id === 'c'));
  await purgeRetiredAutoHoldingAlertsDb(db);
  assert.equal(store.length, 1);
  assert.equal(store[0].id, 'b');
});