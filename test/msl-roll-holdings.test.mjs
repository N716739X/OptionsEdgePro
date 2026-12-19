import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  formatMslRollWindowPlain,
  rollPrefillFromHoldingGroup,
} from '../msl-roll-holdings.mjs';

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

test('formatMslRollWindowPlain describes closed window with MR', () => {
  const s = formatMslRollWindowPlain({ mr: 1.29, buyDivConfirmed: false, hasMR: true });
  assert.match(s, /closed/i);
  assert.match(s, /\+1\.29/);
});

test('marketwatch removes MSL Adjust nav tab and adds roll modal', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.ok(!dev.includes('data-tab="msl-adjust">MSL Adjust'), 'top nav should not list MSL Adjust tab');
  assert.ok(!dev.includes('id="panel-msl-adjust"'), 'standalone MSL Adjust panel removed');
  assert.match(dev, /id="msl-roll-modal"/);
  assert.match(dev, /Plan a roll/);
  assert.match(dev, /mrhRollPrefillFromHoldingGroup/);
});