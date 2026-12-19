import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  alertMatchesGroup,
  alertsForGroup,
  buildGroupAlertPanelModel,
  buildHoldingAlertUiContext,
  classifyAlertSourceTag,
  countActiveAlertsForGroup,
  formatAlertDistanceText,
  holdingGroupKey,
  HOLDING_ALERT_CHECK_SCHEDULE,
  isAlertActive,
} from '../holding-alert-display.mjs';

const TSLA_MSL = {
  strategy: 'MSL',
  symbol: 'TSLA',
  expiry: '2028-12-15',
  callStrike: 240,
  soldPutStrike: 300,
  boughtPutStrike: 240,
  legs: [
    { id: 'c1', units: 3, position: { id: 'c1', type: 'option', symbol: 'TSLA', units: 3, option: { right: 'call', strike: 240, expiry: '2028-12-15' } } },
    { id: 'sp1', units: -3, position: { id: 'sp1', type: 'option', symbol: 'TSLA', units: -3, option: { right: 'put', strike: 300, expiry: '2028-12-15' } } },
    { id: 'bp1', units: 3, position: { id: 'bp1', type: 'option', symbol: 'TSLA', units: 3, option: { right: 'put', strike: 240, expiry: '2028-12-15' } } },
  ],
};

const HOLDINGS = TSLA_MSL.legs.map((l) => l.position);

const ALERTS = [
  { id: 'a1', type: 'mr_minus_2', symbol: 'TSLA', positionId: null, params: {}, armed: 1, updatedAt: 1 },
  {
    id: 'a2',
    type: 'option_near_strike_pct',
    symbol: 'TSLA',
    positionId: 'sp1',
    params: { pct: 10 },
    armed: 1,
    updatedAt: 2,
  },
  {
    id: 'a3',
    type: 'option_dte',
    symbol: 'TSLA',
    positionId: 'c1',
    params: { days: 90 },
    armed: 1,
    updatedAt: 3,
  },
];

test('schedule note matches cron documentation', () => {
  assert.match(HOLDING_ALERT_CHECK_SCHEDULE, /15 minutes/);
  assert.match(HOLDING_ALERT_CHECK_SCHEDULE, /8:30 AM–3:00 PM CT/);
});

test('holdingGroupKey is stable for manual groups', () => {
  const manual = {
    manual: true,
    id: 'mg-abc',
    strategy: 'Custom',
    symbol: 'PLTR',
    legs: [{ id: 'c1', units: 1 }],
  };
  assert.equal(holdingGroupKey(manual), 'manual|mg-abc');
  assert.equal(countActiveAlertsForGroup(manual, ALERTS), 0);
});

test('alertMatchesGroup includes leg and underlying alerts', () => {
  assert.equal(alertMatchesGroup(ALERTS[0], TSLA_MSL), true);
  assert.equal(alertMatchesGroup(ALERTS[1], TSLA_MSL), true);
  assert.equal(alertMatchesGroup({ ...ALERTS[0], symbol: 'AAPL' }, TSLA_MSL), false);
  assert.equal(
    alertMatchesGroup({ id: 'x', type: 'price_above', symbol: 'TSLA', positionId: 'other', params: { price: 1 }, armed: 1 }, TSLA_MSL),
    false,
  );
});

test('TSLA MSL example — distances and labels', () => {
  const now = new Date('2026-12-19T18:00:00Z');
  const ctx = buildHoldingAlertUiContext('TSLA', HOLDINGS, {
    underlyingPrice: 393.33,
    mr: 0.45,
    now,
  });

  assert.equal(formatAlertDistanceText(ALERTS[0], ctx), 'TSLA MR ≤ −2: now 0.45');
  assert.equal(
    formatAlertDistanceText(ALERTS[1], ctx),
    'Short put $300 within 10%: TSLA $393.33 is 31.1% away',
  );
  const dteLine = formatAlertDistanceText(ALERTS[2], ctx);
  assert.match(dteLine, /≤ 90 days left: \d+ days left/);
  assert.equal(dteLine, '≤ 90 days left: 727 days left');

  assert.equal(classifyAlertSourceTag(ALERTS[0], TSLA_MSL), 'Laura rule');
  assert.equal(classifyAlertSourceTag(ALERTS[1], TSLA_MSL), 'Safety net (app)');

  assert.equal(countActiveAlertsForGroup(TSLA_MSL, ALERTS), 3);
  const panel = buildGroupAlertPanelModel(TSLA_MSL, ALERTS, ctx);
  assert.equal(panel.activeCount, 3);
  assert.equal(panel.items.length, 3);
  assert.equal(isAlertActive({ armed: 0 }), false);
  assert.equal(alertsForGroup(TSLA_MSL, ALERTS).length, 3);
});