import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  formatMslRollWindowPlain,
  mslRollMergeExpirations,
  rollPrefillFromHoldingGroup,
  signedLegUnits,
} from '../msl-roll-holdings.mjs';

test('signedLegUnits respects side when qty is positive', () => {
  assert.equal(signedLegUnits({ qty: 2, side: 'short', position: { side: 'short' } }), -2);
  assert.equal(signedLegUnits({ qty: 1, side: 'long', position: { units: 1 } }), 1);
});

test('rollPrefillFromHoldingGroup fills MSL legs and cost basis', () => {
  const g = {
    strategy: 'MSL',
    symbol: 'slv',
    expiry: '2028-01-21',
    callStrike: 28,
    soldPutStrike: 26,
    boughtPutStrike: 22,
    legs: [
      {
        units: 1,
        position: {
          type: 'option',
          avgCost: 12.5,
          option: { right: 'call', strike: 28, expiry: '2028-01-21' },
        },
      },
      {
        units: -1,
        position: {
          type: 'option',
          avgCost: 4.2,
          option: { right: 'put', strike: 26, expiry: '2028-01-21' },
        },
      },
      {
        units: 1,
        position: {
          type: 'option',
          avgCost: 1.1,
          option: { right: 'put', strike: 22, expiry: '2028-01-21' },
        },
      },
    ],
  };
  const p = rollPrefillFromHoldingGroup(g);
  assert.equal(p.mode, 'msl');
  assert.equal(p.ticker, 'SLV');
  assert.equal(p.callStrike, 28);
  assert.equal(p.shortPutStrike, 26);
  assert.equal(p.longPutStrike, 22);
  assert.equal(p.expiry, '2028-01-21');
  assert.equal(p.entryCallCost, 12.5);
  assert.equal(p.entryPutSpreadCredit, 4.2 - 1.1);
});

test('rollPrefillFromHoldingGroup reads short put from side+qty (E*TRADE style)', () => {
  const g = {
    strategy: 'MSL',
    symbol: 'SLV',
    callStrike: 55,
    boughtPutStrike: 50,
    legs: [
      { qty: 1, side: 'long', position: { type: 'option', avgCost: 20, option: { right: 'call', strike: 55, expiry: '2027-06-17' } } },
      { qty: 1, side: 'short', position: { type: 'option', avgCost: 5.5, option: { right: 'put', strike: 55, expiry: '2027-06-17' } } },
      { qty: 1, side: 'long', position: { type: 'option', avgCost: 2.1, option: { right: 'put', strike: 50, expiry: '2027-06-17' } } },
    ],
  };
  const p = rollPrefillFromHoldingGroup(g);
  assert.equal(p.shortPutStrike, 55);
  assert.equal(p.longPutStrike, 50);
  assert.equal(p.expiry, '2027-06-17');
  assert.equal(p.entryCallCost, 20);
  assert.equal(p.entryPutSpreadCredit, 5.5 - 2.1);
});

test('rollPrefillFromHoldingGroup derives expiry from legs when meta missing', () => {
  const g = {
    strategy: 'MSL',
    symbol: 'X',
    soldPutStrike: 30,
    boughtPutStrike: 25,
    callStrike: 40,
    legs: [
      { units: 1, position: { type: 'option', option: { right: 'call', strike: 40, expiry: '2029-03-15' } } },
      { units: -1, position: { type: 'option', option: { right: 'put', strike: 30, expiry: '2029-03-15' } } },
      { units: 1, position: { type: 'option', option: { right: 'put', strike: 25, expiry: '2029-03-15' } } },
    ],
  };
  const p = rollPrefillFromHoldingGroup(g);
  assert.equal(p.expiry, '2029-03-15');
});

test('rollPrefillFromHoldingGroup fills SL without long put', () => {
  const g = {
    strategy: 'SL',
    symbol: 'AAPL',
    expiry: '2027-12-17',
    callStrike: 200,
    putStrike: 200,
    legs: [
      {
        units: 1,
        position: {
          type: 'option',
          avgCost: 8,
          option: { right: 'call', strike: 200, expiry: '2027-12-17' },
        },
      },
      {
        units: -1,
        position: {
          type: 'option',
          avgCost: 7.5,
          option: { right: 'put', strike: 200, expiry: '2027-12-17' },
        },
      },
    ],
  };
  const p = rollPrefillFromHoldingGroup(g);
  assert.equal(p.mode, 'sl');
  assert.equal(p.shortPutStrike, 200);
  assert.equal(p.longPutStrike, null);
  assert.equal(p.entryCallCost, 8);
  assert.equal(p.entryPutSpreadCredit, null);
});

test('mslRollMergeExpirations adds held expiry not on chain list', () => {
  const m = mslRollMergeExpirations(['2028-01-01', '2029-01-01'], '2027-06-17');
  assert.ok(m.expirations.includes('2027-06-17'));
  assert.equal(m.selected, '2027-06-17');
});

test('formatMslRollWindowPlain describes closed window with MR', () => {
  const s = formatMslRollWindowPlain({ mr: 1.29, buyDivConfirmed: false, hasMR: true });
  assert.match(s, /closed/i);
  assert.match(s, /\+1\.29/);
});

test('marketwatch roll panel prefills and auto-scan hooks', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.ok(!dev.includes('data-tab="msl-adjust">MSL Adjust'), 'top nav should not list MSL Adjust tab');
  assert.match(dev, /openMslRollPanelAfterPrefill/);
  assert.match(dev, /loadMslAdjExpirations\(ticker/);
  assert.match(dev, /refreshMslRollWindowBanner\(prefill\.ticker\)/);
  assert.match(dev, /mrhSignedLegUnits/);
});