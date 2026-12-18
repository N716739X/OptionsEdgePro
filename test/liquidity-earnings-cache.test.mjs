import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  EARNINGS_FALLBACK,
  chainTotalOpenInterest,
  findBestExpiry,
  hardcodedEarningsDate,
  isOptionsMarketHoursCT,
  liquidityBlocksIdealEntry,
  optionsChainCacheTtl,
  suggestMoreLiquidExpiry,
  noteLiquidExpiryOutsideWindow,
} from '../worker.js';

test('chain total open interest sums listed strikes', () => {
  assert.equal(chainTotalOpenInterest({ openInterest: [10, 20, null] }), 30);
  assert.equal(chainTotalOpenInterest({ openInterest: [] }), null);
});

test('liquidityBlocksIdealEntry catches thin strike, thin expiry, and wide spreads', () => {
  assert.equal(liquidityBlocksIdealEntry({ strikeOi: 50, expiryTotalOi: 2000, wideSpread: false }), true);
  assert.equal(liquidityBlocksIdealEntry({ strikeOi: 200, expiryTotalOi: 400, wideSpread: false }), true);
  assert.equal(liquidityBlocksIdealEntry({ strikeOi: 200, expiryTotalOi: 800, wideSpread: true }), true);
  assert.equal(liquidityBlocksIdealEntry({ strikeOi: 200, expiryTotalOi: 800, wideSpread: false }), false);
});

test('findBestExpiry prefers higher open interest among valid expiries', () => {
  const exps = ['2027-01-15', '2027-02-19', '2027-01-22'];
  const oi = { '2027-01-15': 120, '2027-02-19': 40, '2027-01-22': 900 };
  const now = new Date('2026-12-18T18:00:00Z');
  assert.equal(findBestExpiry(exps, 30, 45, { oiByExpiry: oi, now }), '2027-01-22');
});

test('suggestMoreLiquidExpiry stays inside the DTE window', () => {
  const exps = ['2027-01-22', '2027-01-29'];
  const oi = { '2027-01-22': 90, '2027-01-29': 800 };
  const now = new Date('2026-12-18T18:00:00Z');
  const alt = suggestMoreLiquidExpiry({
    currentExpiry: '2027-01-22',
    currentTotalOi: 90,
    expirations: exps,
    oiByExpiry: oi,
    minDTE: 30,
    maxDTE: 45,
    now,
  });
  assert.equal(alt.expiry, '2027-01-29');
  assert.equal(alt.totalOi, 800);
});

test('noteLiquidExpiryOutsideWindow only suggests expiries outside the income window', () => {
  const exps = ['2027-01-08', '2027-01-22'];
  const oi = { '2027-01-08': 5000, '2027-01-22': 90 };
  const now = new Date('2026-12-18T18:00:00Z');
  const note = noteLiquidExpiryOutsideWindow({
    currentTotalOi: 90,
    expirations: exps,
    oiByExpiry: oi,
    minDTE: 30,
    maxDTE: 45,
    now,
  });
  assert.equal(note.expiry, '2027-01-08');
  assert.ok(note.dte < 30 || note.dte > 45);
});

test('options chain cache TTL is 5 minutes during CT market hours', () => {
  const open = new Date('2026-12-18T16:00:00Z'); // Thu 10:00 CT (CST)
  const closed = new Date('2026-12-18T22:00:00Z');
  assert.equal(isOptionsMarketHoursCT(open), true);
  assert.equal(optionsChainCacheTtl(open), 5 * 60 * 1000);
  assert.equal(isOptionsMarketHoursCT(closed), false);
  assert.equal(optionsChainCacheTtl(closed), 15 * 60 * 1000);
});

test('hardcoded earnings fallback uses 2027 watchlist dates with estimated flags', () => {
  assert.equal(EARNINGS_FALLBACK.AVGO.estimated, false);
  assert.equal(EARNINGS_FALLBACK.TSLA.estimated, true);
  const row = hardcodedEarningsDate('AMD', '2026-12-18');
  assert.equal(row.date, '2027-02-02');
  assert.equal(row.estimated, true);
  assert.equal(hardcodedEarningsDate('AMD', '2027-02-03'), null);
});