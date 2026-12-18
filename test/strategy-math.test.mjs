import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  IA11_TICKERS,
  TIER_LIMITS,
  breakevenGapPct,
  breakevenWithin10,
  legLiquidity,
  mslPutCreditGuidance,
  resolveIvRankSource,
  resolveTypedStrike,
  sameStrikeAtmSynthetic,
  scoreMslChains,
} from '../worker.js';

test('watchlist limits match the 9 IA names plus 14 custom', () => {
  assert.equal(IA11_TICKERS.length, 9);
  assert.equal(TIER_LIMITS.ia.maxTotal, 9);
  assert.equal(TIER_LIMITS.trader.maxCustom, 14);
  assert.equal(TIER_LIMITS.trader.maxTotal, 23);
});

test('resolveTypedStrike keeps an exact listed strike and reports a snap', () => {
  const strikes = [100, 105, 110, 120];
  const exact = resolveTypedStrike(strikes, 105);
  assert.equal(exact.snapped, false);
  assert.equal(exact.strike, 105);
  assert.equal(exact.idx, 1);

  const off = resolveTypedStrike(strikes, 106);
  assert.equal(off.snapped, true);
  assert.equal(off.strike, 105);
  assert.equal(off.typed, 106);

  // An exact off-round strike is graded as typed, not replaced by a round neighbor.
  const raw = resolveTypedStrike([320, 325, 330], 325);
  assert.equal(raw.snapped, false);
  assert.equal(raw.strike, 325);
});

test('MSL breakeven-within-10% uses the same-strike ATM synthetic, not the deep-ITM call', () => {
  const price = 100;
  const callChain = {
    strike: [50, 100],
    mid: [62, 15],
    bid: [60, 14],
    ask: [64, 16],
  };
  const putChain = {
    strike: [50, 80, 100],
    mid: [2, 8, 12],
    bid: [1.5, 7, 11],
    ask: [2.5, 9, 13],
  };
  const atm = sameStrikeAtmSynthetic(price, callChain, putChain);
  assert.equal(atm.strike, 100);
  assert.equal(atm.netDebit, 3);
  assert.equal(atm.breakeven, 103);

  // MSL on the deep-ITM call: strike 50, net debit 60 (call 62 − put credit 2) → BE 110.
  const mslBe = 110;
  // Old check built the synthetic on the deep-ITM call: 50 + (62 − 20) = 92.
  const deepItmSlBe = 92;
  assert.equal(breakevenWithin10(mslBe, deepItmSlBe), false);
  // True ATM synthetic is inside 10% (110 vs 103 ≈ 6.8%).
  assert.equal(breakevenWithin10(mslBe, atm.breakeven), true);
  assert.ok(breakevenGapPct(mslBe, atm.breakeven) < 10);
  assert.equal(breakevenWithin10(null, atm.breakeven), null);
});

test('leg liquidity flags a bid-ask wider than 15% of mid and OI under 100', () => {
  const wide = legLiquidity(1, 1.4, 1.2, 500);
  assert.equal(wide.wideSpread, true);
  assert.equal(wide.thinOi, false);
  const thin = legLiquidity(1, 1.05, 1.02, 40);
  assert.equal(thin.wideSpread, false);
  assert.equal(thin.thinOi, true);
  const ok = legLiquidity(1, 1.05, 1.02, 250);
  assert.equal(ok.wideSpread, false);
  assert.equal(ok.thinOi, false);
  assert.equal(legLiquidity(null, null, 1, null).wideSpread, false);
});

test('put credit under 42% stays anchored at the ATM short put', () => {
  const msg = mslPutCreditGuidance(30);
  assert.match(msg, /ATM/);
  assert.match(msg, /20–30%/);
  assert.match(msg, /Do not move the short put further OTM/);
  assert.equal(mslPutCreditGuidance(42), null);
  assert.equal(mslPutCreditGuidance(55), null);
});

test('IV rank source is seed, accum, or null for the proxy fallback', () => {
  const seeded = resolveIvRankSource('NVDA', 40, null);
  assert.equal(seeded.source, 'seed');
  assert.ok(seeded.rank >= 0 && seeded.rank <= 100);
  // NVDA seed low 32.2, high 54.93. Live 40 sits inside that range.
  const expected = (40 - 32.2) / (54.93 - 32.2) * 100;
  assert.ok(Math.abs(seeded.rank - expected) < 0.01);

  const mature = resolveIvRankSource('NVDA', 40, { hi: 50, lo: 30, count: 80, spanDays: 320 });
  assert.equal(mature.source, 'accum');
  assert.equal(mature.rank, (40 - 30) / (50 - 30) * 100);

  assert.equal(resolveIvRankSource('ZZZZ', 40, null), null);
  const youngUnseeded = resolveIvRankSource('ZZZZ', 40, { hi: 50, lo: 30, count: 4, spanDays: 10 });
  assert.equal(youngUnseeded.source, 'accum');
});

test('scoreMslChains 3x target is call strike + 3 x net debit', () => {
  const price = 100;
  const callChain = {
    strike: [70],
    mid: [40],
    openInterest: [800],
  };
  // ATM short put 100, long put 80 (width 20 = 20% of price). Credit 10 / 20 = 50%.
  const putChain = {
    strike: [80, 100],
    mid: [4, 14],
    openInterest: [400, 900],
  };
  const out = scoreMslChains(price, -2.5, '2028-01-21', 700, callChain, putChain, 140);
  assert.equal(out.chainScored, true);
  const netDebit = 40 - (14 - 4);
  const callStrike = 70;
  assert.equal(out.target3x, callStrike + 3 * netDebit);
  assert.equal(out.target3x, 160);
  assert.equal(out.threeXFail, true);
  const risk = netDebit + 20;
  assert.notEqual(out.target3x, callStrike + 3 * risk);
});
