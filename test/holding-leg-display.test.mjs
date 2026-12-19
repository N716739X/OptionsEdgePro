import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildStrikeLadderLayout,
  collectStrikeLadderPoints,
  estimateLadderBreakeven,
  findExpirationBreakevenRoots,
  formatGroupNetBasisLine,
  groupExpirationPnlPerShare,
  holdingLegRoleLabel,
  ladderBreakevenLineLabel,
  ladderLegendForMarkers,
  legExpiryExtra,
  resolveLadderLabelOverlaps,
  signedOptionNetPerShare,
  sortGroupLegsForDisplay,
  strikeLadderPct,
  strikeLadderPadding,
} from '../holding-leg-display.mjs';

function optLeg(strike, right, units, avgCost) {
  const pos = {
    type: 'option',
    option: { strike, right, expiry: '2028-12-15' },
    units,
  };
  if (avgCost != null) pos.avgCost = avgCost;
  return {
    position: pos,
    units,
    qty: Math.abs(units),
  };
}

function near(a, b, tol = 0.02) {
  assert.ok(Math.abs(a - b) <= tol, `${a} vs ${b}`);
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
      optLeg(90, 'call', 1, 55),
      optLeg(145, 'put', -1, 54),
      optLeg(110, 'put', 1, 0.5),
    ],
  };
  const be = estimateLadderBreakeven(group, 132.26);
  assert.ok(be != null);
  const { markers, domain } = collectStrikeLadderPoints(group, 132.26, be);
  assert.ok(domain);
  const kinds = markers.map((m) => m.kind);
  assert.ok(kinds.includes('spot'));
  assert.ok(kinds.includes('breakeven'));
  assert.ok(kinds.includes('long_call'));
  assert.equal(markers.filter((m) => m.kind === 'spot')[0].strike, 132.26);
});

test('signedOptionNetPerShare debits long legs and credits shorts', () => {
  const group = {
    strategy: 'MSL',
    legs: [
      optLeg(100, 'call', 1, 62),
      optLeg(120, 'put', 1, 0.85),
      optLeg(150, 'put', -1, 61.5),
    ],
  };
  const signed = signedOptionNetPerShare(group);
  assert.equal(signed.perShare, 62 + 0.85 - 61.5);
  assert.equal(formatGroupNetBasisLine(group), '$1.35/sh net debit');
  near(estimateLadderBreakeven(group), 125.68, 0.05);
});

test('collectStrikeLadderPoints omits invalid spot', () => {
  const group = { strategy: 'CSP', strike: 115, legs: [optLeg(115, 'put', -1, 2)] };
  const withZero = collectStrikeLadderPoints(group, 0, 113);
  assert.ok(!withZero.markers.some((m) => m.kind === 'spot'));
  const withReal = collectStrikeLadderPoints(group, 204.26, 113);
  assert.ok(withReal.markers.some((m) => m.kind === 'spot' && m.strike === 204.26));
});

test('NVDA split-strike SL exact expiration breakeven', () => {
  const group = {
    strategy: 'SL',
    symbol: 'NVDA',
    legs: [optLeg(140, 'call', 1, 5), optLeg(165, 'put', -1, 2.11)],
  };
  assert.equal(signedOptionNetPerShare(group).perShare, 2.89);
  near(estimateLadderBreakeven(group, 141.22), 153.95);
});

test('MRVL split-strike SL breakeven when short put is near call', () => {
  const group = {
    strategy: 'SL',
    symbol: 'MRVL',
    legs: [optLeg(75, 'call', 1, 30), optLeg(80, 'put', -1, 5.49)],
  };
  near(signedOptionNetPerShare(group).perShare, 24.51);
  near(estimateLadderBreakeven(group, 99), 99.51);
});

test('MSL breakeven SKHY-shaped fixture (split put spread)', () => {
  const skhy = {
    strategy: 'MSL',
    symbol: 'SKHY',
    callStrike: 90,
    legs: [
      optLeg(90, 'call', 1, 55),
      optLeg(110, 'put', 1, 0.5),
      optLeg(160, 'put', -1, 54.33),
    ],
  };
  near(signedOptionNetPerShare(skhy).perShare, 1.17);
  near(estimateLadderBreakeven(skhy), 125.59, 0.02);
  near(groupExpirationPnlPerShare(skhy, 160), 68.83, 0.02);
  near(groupExpirationPnlPerShare(skhy, 110), -31.17, 0.02);
});

test('MSL breakeven SPCX-shaped fixture (exact piecewise root)', () => {
  const spcx = {
    strategy: 'MSL',
    symbol: 'SPCX',
    callStrike: 100,
    legs: [
      optLeg(100, 'call', 1, 62),
      optLeg(120, 'put', 1, 0.85),
      optLeg(150, 'put', -1, 61.5),
    ],
  };
  near(estimateLadderBreakeven(spcx), 125.68, 0.05);
});

test('MSL breakeven PLTR-shaped fixture', () => {
  const pltr = {
    strategy: 'MSL',
    symbol: 'PLTR',
    callStrike: 140,
    legs: [
      optLeg(140, 'call', 1, 58),
      optLeg(140, 'put', 1, 1.5),
      optLeg(115, 'put', -1, 58.38),
    ],
  };
  const roots = findExpirationBreakevenRoots(pltr);
  assert.ok(roots && roots.length >= 1);
  const be = estimateLadderBreakeven(pltr, 150);
  assert.ok(roots.some((r) => Math.abs(r - be) < 0.05));
  near(groupExpirationPnlPerShare(pltr, be), 0, 0.05);
});

test('estimateLadderBreakeven CSP strike minus credit per share', () => {
  const group = {
    strategy: 'CSP',
    strike: 115,
    netCost: 185.6,
    legs: [{
      position: {
        type: 'option',
        avgCost: 1.856,
        option: { strike: 115, right: 'put', expiry: '2028-12-15' },
        units: -1,
      },
      units: -1,
      qty: 1,
    }],
  };
  near(estimateLadderBreakeven(group), 115 - 1.856);
  group.legs[0].position.avgCost = null;
  near(estimateLadderBreakeven(group), 115 - 1.856, 0.02);
});

test('PLTR CSP breakeven $96.44 with $18.56/sh credit', () => {
  const group = {
    strategy: 'CSP',
    strike: 115,
    legs: [{
      position: {
        type: 'option',
        avgCost: 18.56,
        option: { strike: 115, right: 'put', expiry: '2028-12-15' },
        units: -1,
      },
      units: -1,
      qty: 1,
    }],
  };
  near(estimateLadderBreakeven(group), 96.44);
});

test('estimateLadderBreakeven CC share basis minus call credit', () => {
  const group = {
    strategy: 'CC',
    callStrike: 220,
    legs: [
      { position: { type: 'stock', avgCost: 200, units: 100 }, units: 100, qty: 100 },
      {
        position: {
          type: 'option',
          avgCost: 4.5,
          option: { strike: 220, right: 'call', expiry: '2028-12-15' },
          units: -1,
        },
        units: -1,
        qty: 1,
      },
    ],
  };
  near(estimateLadderBreakeven(group), 200 - 4.5);
});

test('Collar breakeven uses stock basis and both option legs', () => {
  const group = {
    strategy: 'Collar',
    legs: [
      { position: { type: 'stock', avgCost: 100, units: 100 }, units: 100, qty: 100 },
      optLeg(130, 'call', -1, 3),
      optLeg(90, 'put', 1, 2),
    ],
  };
  const be = estimateLadderBreakeven(group, 105);
  assert.ok(be != null);
  near(groupExpirationPnlPerShare(group, be), 0, 0.05);
});

test('ladder breakeven label and legend', () => {
  assert.equal(ladderBreakevenLineLabel(101.35), 'BE $101.35');
  const legend = ladderLegendForMarkers([
    { kind: 'short_put' },
    { kind: 'spot' },
    { kind: 'breakeven' },
  ]);
  assert.deepEqual(legend.map((x) => x.key), ['short_put', 'price', 'breakeven']);
});

test('resolveLadderLabelOverlaps puts spot above track and stacks close labels', () => {
  const dom = { min: 90, max: 210 };
  const placed = resolveLadderLabelOverlaps(
    [
      { kind: 'spot', strike: 141.22 },
      { kind: 'breakeven', strike: 142.89 },
      { kind: 'long_call', strike: 140 },
    ],
    dom.min,
    dom.max,
    5,
  );
  const spot = placed.find((m) => m.kind === 'spot');
  const be = placed.find((m) => m.kind === 'breakeven');
  assert.equal(spot.labelRow, -1);
  assert.ok(be.labelRow >= 0);
  const nvdaClose = resolveLadderLabelOverlaps(
    [
      { kind: 'short_put', strike: 115 },
      { kind: 'breakeven', strike: 113 },
    ],
    dom.min,
    dom.max,
    8,
  );
  assert.ok(nvdaClose.some((m) => m.labelRow >= 1));
});

test('buildStrikeLadderLayout includes breakeven tooltip and label', () => {
  const group = {
    strategy: 'CSP',
    strike: 115,
    legs: [{
      position: {
        type: 'option',
        avgCost: 18.56,
        option: { strike: 115, right: 'put', expiry: '2028-12-15' },
        units: -1,
      },
      units: -1,
      qty: 1,
    }],
  };
  const layout = buildStrikeLadderLayout(group, 204.26);
  const be = layout.markers.find((m) => m.kind === 'breakeven');
  assert.ok(be);
  assert.equal(be.lineLabel, 'BE $96.44');
  assert.match(be.tooltip, /starts losing money/i);
  const spot = layout.markers.find((m) => m.kind === 'spot');
  assert.equal(spot.labelRow, -1);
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