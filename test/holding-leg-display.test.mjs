import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  collectStrikeLadderPoints,
  estimateLadderBreakeven,
  holdingLegRoleLabel,
  legExpiryExtra,
  sortGroupLegsForDisplay,
  strikeLadderPct,
  strikeLadderPadding,
} from '../holding-leg-display.mjs';

function optLeg(strike, right, units) {
  return {
    position: {
      type: 'option',
      option: { strike, right, expiry: '2028-12-15' },
      units,
    },
    units,
    qty: Math.abs(units),
  };
}

test('holdingLegRoleLabel MSL legs', () => {
  const g = { strategy: 'MSL', callStrike: 90, soldPutStrike: 145, boughtPutStrike: 110 };
  const call = holdingLegRoleLabel('MSL', optLeg(90, 'call', 1).position, 1, g);
  const shortPut = holdingLegRoleLabel('MSL', optLeg(145, 'put', -1).position, -1, g);
  const longPut = holdingLegRoleLabel('MSL', optLeg(110, 'put', 1).position, 1, g);
  assert.equal(call.detail, 'Upside · Long $90 call');
  assert.equal(shortPut.detail, 'Income · Short $145 put');
  assert.equal(longPut.detail, 'Protection · Long $110 put');
});

test('holdingLegRoleLabel SL and CSP', () => {
  const slCall = holdingLegRoleLabel('SL', optLeg(100, 'call', 1).position, 1, {});
  const slPut = holdingLegRoleLabel('SL', optLeg(100, 'put', -1).position, -1, {});
  assert.equal(slCall.detail, 'Upside · Long $100 call');
  assert.equal(slPut.detail, 'Income · Short $100 put');
  const csp = holdingLegRoleLabel('CSP', optLeg(80, 'put', -1).position, -1, {});
  assert.equal(csp.detail, 'Income · Short $80 put');
});

test('holdingLegRoleLabel CC and Collar', () => {
  const stock = holdingLegRoleLabel('CC', { type: 'stock', units: 100 }, 100, {});
  assert.equal(stock.detail, 'Shares');
  const cc = holdingLegRoleLabel('CC', optLeg(120, 'call', -1).position, -1, {});
  assert.equal(cc.detail, 'Income · Short $120 call');
  const cap = holdingLegRoleLabel('Collar', optLeg(130, 'call', -1).position, -1, {});
  assert.equal(cap.detail, 'Cap · Short $130 call');
  const floor = holdingLegRoleLabel('Collar', optLeg(90, 'put', 1).position, 1, {});
  assert.equal(floor.detail, 'Protection · Long $90 put');
});

test('legExpiryExtra hides matching card expiry', () => {
  assert.equal(legExpiryExtra('2028-12-15', '2028-12-15'), '');
  assert.equal(legExpiryExtra('2029-01-19', '2028-12-15'), ' · 2029-01-19');
});

test('strikeLadderPadding and pct', () => {
  const dom = strikeLadderPadding(90, 145);
  assert.ok(dom.min < 90);
  assert.ok(dom.max > 145);
  const atLowStrike = strikeLadderPct(90, dom.min, dom.max);
  assert.ok(atLowStrike > 0 && atLowStrike < 25);
  assert.equal(strikeLadderPct(dom.max, dom.min, dom.max), 100);
  const mid = strikeLadderPct(117.5, 100, 135);
  assert.ok(mid > 40 && mid < 60);
});

test('collectStrikeLadderPoints includes spot and breakeven', () => {
  const group = {
    strategy: 'MSL',
    callStrike: 90,
    legs: [
      optLeg(90, 'call', 1),
      optLeg(145, 'put', -1),
      optLeg(110, 'put', 1),
    ],
  };
  const { markers, domain } = collectStrikeLadderPoints(group, 132.26, 95);
  assert.ok(domain);
  const kinds = markers.map((m) => m.kind);
  assert.ok(kinds.includes('spot'));
  assert.ok(kinds.includes('breakeven'));
  assert.ok(kinds.includes('long_call'));
  assert.equal(markers.filter((m) => m.kind === 'spot')[0].strike, 132.26);
});

test('estimateLadderBreakeven MSL from net basis', () => {
  const group = {
    strategy: 'MSL',
    callStrike: 90,
    netCost: 2500,
    legs: [optLeg(90, 'call', 1)],
  };
  const be = estimateLadderBreakeven(group);
  assert.equal(be, 90 + 25);
});

test('sortGroupLegsForDisplay orders MSL upside before income', () => {
  const legs = [
    optLeg(110, 'put', 1),
    optLeg(145, 'put', -1),
    optLeg(90, 'call', 1),
  ];
  const sorted = sortGroupLegsForDisplay('MSL', legs);
  assert.equal(sorted[0].position.option.strike, 90);
});