import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  CC_OTM_FALLBACK_MIN_PCT,
  CC_OTM_FALLBACK_MAX_PCT,
  CC_RESISTANCE_NEAR_PCT,
  INCOME_THIN_PREM_ABS,
  INCOME_THIN_PREM_PCT_OF_PRICE,
  INCOME_TRADE_WIDE_SPREAD_PCT,
  annualizeIncomeReturnPct,
  buildCcYourTradeText,
  ccCalledAwayReturnPct,
  ccPremiumReturnPct,
  gradeFromParts,
  ccParts,
  incomePremiumThin,
  incomeSpreadWide,
  levelNearAbove,
  liveMrScore,
  pickCoveredCallStrike,
  yourTradeVerdict,
  latestClosedUs4hBarOpenMs,
} from '../worker.js';

test('AVGO-like: far resistance uses 5–8% OTM strike, not strike at 52-week high', () => {
  const spot = 390;
  const resistance = 493.32;
  assert.equal(levelNearAbove(spot, resistance), false);
  const strikes = [400, 405, 410, 415, 420, 425, 430, 480, 490, 500];
  const mids = strikes.map((k) => (k <= 430 ? 1.2 - (k - 400) * 0.02 : 0.69));
  const picked = pickCoveredCallStrike(strikes, resistance, spot, { mids });
  assert.equal(picked.mode, 'otm_fallback');
  assert.match(picked.note, /No nearby resistance/);
  assert.ok(picked.strike >= spot * (1 + CC_OTM_FALLBACK_MIN_PCT) - 0.5);
  assert.ok(picked.strike <= spot * (1 + CC_OTM_FALLBACK_MAX_PCT) + 0.5);
  assert.notEqual(picked.strike, 490);
  assert.notEqual(picked.strike, 480);
});

test('near resistance still picks strike closest to resistance', () => {
  const picked = pickCoveredCallStrike([445, 500, 510], 505, 497.6);
  assert.equal(picked.mode, 'resistance');
  assert.equal(picked.strike, 500);
});

test('income premium thin and spread wide constants and gates', () => {
  assert.equal(INCOME_THIN_PREM_PCT_OF_PRICE, 0.005);
  assert.equal(INCOME_THIN_PREM_ABS, 0.25);
  assert.equal(INCOME_TRADE_WIDE_SPREAD_PCT, 25);
  assert.equal(CC_RESISTANCE_NEAR_PCT, 0.10);
  assert.equal(incomePremiumThin(0.69, 390), true);
  assert.equal(incomePremiumThin(2.5, 390), false);
  assert.equal(incomeSpreadWide(0.41, 0.97, 0.69), true);
  assert.equal(incomeSpreadWide(2.4, 2.6, 2.5), false);
  assert.equal(yourTradeVerdict({
    grade: 'A', action: 'ENTRY READY', structPct: 1, incomeBlocked: true,
  }).key, 'WAIT');
});

test('CC return % uses premium return; called-away is separate', () => {
  const spot = 390;
  const strike = 410;
  const prem = 0.69;
  const premRet = ccPremiumReturnPct(prem, spot);
  assert.ok(Math.abs(premRet - 0.69 / 390 * 100) < 0.01);
  const called = ccCalledAwayReturnPct(strike, prem, spot);
  assert.ok(Math.abs(called - ((strike - spot) + prem) / spot * 100) < 0.05);
  const ann = annualizeIncomeReturnPct(premRet, 35);
  assert.ok(ann < 20, 'premium annualized should not look like assignment return');
});

test('thin AVGO premium blocks READY on YOUR TRADE even with grade A', () => {
  const now = Date.now();
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.2, direction: 'call',
    mrRecord: { value: 2.2, updatedAt: now, barKey: latestClosedUs4hBarOpenMs(now) },
    entryBlocked: { upDayFail: false, strikeTooClose: false },
  });
  const graded = gradeFromParts(ccParts({
    mrPass: true, resist: false, earn: true, dte: true,
  }), true, ['B']);
  const strikes = [400, 410, 420, 490];
  const mids = [1.1, 0.69, 1.0, 0.69];
  const bids = [0.5, 0.41, 0.9, 0.41];
  const asks = [1.2, 0.97, 1.1, 0.97];
  const trade = buildCcYourTradeText({
    ticker: 'AVGO', expiry: '2027-01-22', dte: 35,
    scoredStrike: 410, spot: 390, resistance: 493.32,
    strikes, mids, bids, asks,
    strikePickNote: 'No nearby resistance — using a standard OTM strike',
    snap: {
      grade: graded.grade, action: folded.action, structPct: 0.75,
      hasMr: true, mrPass: true, mrStale: false, mr: 2.2,
      upDayFail: false, strikeTooClose: false,
    },
    buybackLo: 0.07, buybackHi: 0.14,
  });
  assert.equal(trade.verdict.key, 'WAIT');
  assert.equal(trade.incomeBlocked, true);
  assert.match(JSON.stringify(trade.whyExtra), /Premium too thin|Spread too wide/);
});