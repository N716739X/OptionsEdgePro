import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  GRADE_PTS,
  applyMrGate,
  ccNearResistance,
  ccStrikeSmaPass,
  chooseLeapsScan,
  findBestExpiry,
  leapsExpirations,
  cspBreakevenPass,
  cspParts,
  gradeFromParts,
  mslLetterCaps,
  mslParts,
  mslTarget3x,
  mslWidthPass,
  mrPasses,
  pickCoveredCallStrike,
  fmtSignedPct,
  scoreMslChains,
  scoreToGrade,
  swingLevels,
} from '../worker.js';

test('letter cutoffs match the dashboard: A 85, B 70, C 55, D 40', () => {
  assert.equal(scoreToGrade(85, 100), 'A');
  assert.equal(scoreToGrade(84.9, 100), 'B');
  assert.equal(scoreToGrade(70, 100), 'B');
  assert.equal(scoreToGrade(55, 100), 'C');
  assert.equal(scoreToGrade(40, 100), 'D');
  assert.equal(scoreToGrade(39, 100), 'F');
});

test('four equal CSP pills map to A, B, then D, and MR still gates an A', () => {
  assert.equal(GRADE_PTS.og, 2);
  const full = gradeFromParts(cspParts({
    mrPass: true, breakeven: true, earn: true, dte: true,
  }), true, []);
  assert.equal(full.grade, 'A');
  assert.equal(full.score, 8);
  assert.equal(full.total, 8);

  const oneMiss = gradeFromParts(cspParts({
    mrPass: true, breakeven: false, earn: true, dte: true,
  }), true, []);
  assert.equal(oneMiss.grade, 'B');
  assert.equal(oneMiss.score / oneMiss.total, 0.75);

  const twoMiss = gradeFromParts(cspParts({
    mrPass: true, breakeven: false, earn: false, dte: true,
  }), true, []);
  assert.equal(twoMiss.grade, 'D');

  const unset = gradeFromParts(cspParts({
    mrPass: null, breakeven: true, earn: true, dte: true,
  }), null, []);
  assert.equal(unset.grade, 'B');
  assert.equal(applyMrGate('A', null), 'B');
  assert.equal(applyMrGate('A', false), 'B');

  const failing = gradeFromParts(cspParts({
    mrPass: false, breakeven: true, earn: true, dte: true,
  }), false, []);
  assert.equal(failing.grade, 'B');
  assert.equal(mrPasses(-2, 'bull'), true);
  assert.equal(mrPasses(-1.99, 'bull'), false);
  assert.equal(mrPasses(2, 'call'), true);
  assert.equal(mrPasses(1.99, 'call'), false);
});

test('a manual MR save moves a perfect structure from a capped B to an A, and a clear puts it back', () => {
  function putGrade(mr) {
    const mrPass = mrPasses(mr, 'bull');
    return gradeFromParts(cspParts({
      mrPass, breakeven: true, earn: true, dte: true,
    }), mrPass, []);
  }
  const before = putGrade(null);
  assert.equal(before.grade, 'B');
  const saved = putGrade(-2.1);
  assert.equal(saved.grade, 'A');
  assert.ok(saved.score > before.score);
  const cleared = putGrade(null);
  assert.equal(cleared.grade, 'B');
  assert.equal(cleared.score, before.score);
});

test('CSP breakeven passes against support or the 200 SMA, and price above the SMA is not a check', () => {
  assert.equal(cspBreakevenPass(100, 3, 98), true);
  assert.equal(cspBreakevenPass(100, 3, 97), true);
  assert.equal(cspBreakevenPass(100, 2, 97), false);
  assert.equal(cspBreakevenPass(100, null, 98), null);
  // Breakeven 98 is above the SMA (90) but at support (99).
  assert.equal(cspBreakevenPass(100, 2, 90, 99), true);
  assert.equal(cspBreakevenPass(100, 2, 90, 97), false);
  assert.equal(cspBreakevenPass(100, 2, null, null), null);

  const src = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
  assert.equal(src.includes('price > sma200'), false);
  assert.equal(/n >= 27 && n <= 50/.test(src), false);
});

test('covered-call resistance is within 3% or above, and 200 SMA vs strike is unscored', () => {
  assert.equal(ccNearResistance(100, 100), true);
  assert.equal(ccNearResistance(103, 100), true);
  assert.equal(ccNearResistance(97, 100), true);
  assert.equal(ccNearResistance(96.9, 100), false);
  assert.equal(ccNearResistance(null, 100), null);
  assert.equal(ccStrikeSmaPass(100, 105), true);
  assert.equal(ccStrikeSmaPass(100, 100), true);
  assert.equal(ccStrikeSmaPass(110, 105), false);

  const picked = pickCoveredCallStrike([90, 100, 110, 130], 108, 100);
  assert.equal(picked.strike, 110);
  const fallback = pickCoveredCallStrike([90, 105, 140], null, 100);
  assert.equal(fallback.strike, 105);
  const otmNearRes = pickCoveredCallStrike([445, 500, 510], 505, 497.6);
  assert.equal(otmNearRes.strike, 500);
  assert.equal(pickCoveredCallStrike([440, 445], 500, 497.6).strike, null);
  assert.equal(pickCoveredCallStrike([440, 500], 446, 497.6).strike, 500);
});

test('fmtSignedPct avoids +- on negative values', () => {
  assert.equal(fmtSignedPct(10.57, 2), '+10.57%');
  assert.equal(fmtSignedPct(-10.57, 2), '-10.57%');
  assert.equal(fmtSignedPct(0, 1), '+0.0%');
});

test('MSL pills are the five Laura checks, and a 3x miss caps the letter at B', () => {
  assert.equal(mslWidthPass(20, 100), true);
  assert.equal(mslWidthPass(20.01, 100), false);
  assert.equal(mslTarget3x(240, 75), 465);

  const all = gradeFromParts(mslParts({
    mrPass: true, creditWidth: true, ie: true, riskBe: true, threeX: true,
  }), true, []);
  assert.equal(all.grade, 'A');
  assert.equal(all.score, 10);

  const three = gradeFromParts(mslParts({
    mrPass: true, creditWidth: true, ie: true, riskBe: false, threeX: false,
  }), true, []);
  assert.equal(three.score / three.total, 0.6);
  assert.equal(three.grade, 'C');

  const capped = gradeFromParts(mslParts({
    mrPass: true, creditWidth: true, ie: true, riskBe: true, threeX: false,
  }), true, mslLetterCaps({ threeXFail: true }));
  assert.equal(capped.grade, 'B');
  assert.equal(mslLetterCaps({ threeXFail: false }).length, 0);

  const price = 100;
  const callChain = {
    strike: [70, 100],
    mid: [40, 12],
    openInterest: [800, 900],
  };
  const putTight = {
    strike: [80, 100],
    mid: [4, 14],
    openInterest: [400, 900],
  };
  const tight = scoreMslChains(price, -2.5, '2028-01-21', 700, callChain, putTight, 200);
  assert.equal(tight.c2, true);
  assert.equal(tight.c10, true);
  assert.equal(tight.chainScored, true);

  const putWide = {
    strike: [70, 100],
    mid: [2, 16],
    openInterest: [400, 900],
  };
  const wide = scoreMslChains(price, -2.5, '2028-01-21', 700, callChain, putWide, 200);
  // Picker only considers spreads ≤20% wide — a 30% width ladder no longer scores.
  assert.equal(wide.chainScored, false);

  // Width >20% is a watch flag (c10), not part of the scored c2 credit pill.
  assert.equal(mslWidthPass(21, 100), false);

  const short = scoreMslChains(price, -2.5, '2026-06-01', 200, callChain, putTight, 200);
  assert.equal(short.chainScored, false);
});

test('swing levels use the latest 2-bar pivot, then the 60-day extreme', () => {
  const highs = [10, 11, 14, 12, 11, 13, 12];
  const lows = [8, 7, 9, 6, 8, 9, 8];
  const levels = swingLevels(highs, lows, 60);
  assert.equal(levels.resistance, 14);
  assert.equal(levels.resistanceKind, 'swing');
  assert.equal(levels.support, 6);
  assert.equal(levels.supportKind, 'swing');

  const flatH = Array(10).fill(5);
  const flatL = Array(10).fill(3);
  const flat = swingLevels(flatH, flatL, 60);
  assert.equal(flat.support, 3);
  assert.equal(flat.supportKind, '60-day low');
  assert.equal(flat.resistance, 5);
  assert.equal(flat.resistanceKind, '60-day high');

  const runUpH = [430, 440, 460, 480, 500, 510, 505];
  const runUpL = [420, 430, 450, 470, 490, 495, 490];
  const below = swingLevels(runUpH, runUpL, 60, { price: 497.6 });
  assert.equal(below.resistance != null && below.resistance > 497.6, true);
  assert.equal(below.support != null && below.support < 497.6, true);
  const cappedH = [480, 485, 490, 492, 494, 495, 493];
  const cappedL = [470, 475, 478, 480, 482, 483, 481];
  assert.equal(swingLevels(cappedH, cappedL, 60, { price: 497.6, week52H: 520 }).resistance, 520);
  const ath = swingLevels([500, 505, 510], [490, 495, 498], 60, { price: 515, week52H: 530, week52L: 300 });
  assert.equal(ath.resistance, 530);
  assert.equal(ath.resistanceKind, '52-week high');
});

test('findBestExpiry with oiByExpiry picks the most liquid monthly in range', () => {
  const now = new Date('2026-12-18T18:00:00Z');
  const exps = ['2027-01-22', '2027-01-29'];
  const picked = findBestExpiry(exps, 30, 45, {
    now,
    oiByExpiry: { '2027-01-22': 50, '2027-01-29': 1200 },
  });
  assert.equal(picked, '2027-01-29');
});

test('leapsExpirations drops income-window expiries and sorts farthest first', () => {
  const income = '2027-01-22';
  const leapA = '2029-06-15';
  const leapB = '2028-01-21';
  const list = leapsExpirations([income, leapB, leapA], new Date('2026-12-18T12:00:00Z'));
  assert.equal(list.indexOf(income), -1);
  assert.deepEqual(list, [leapA, leapB]);
});

test('LEAPS selection keeps the furthest expiry whose ATM open interest clears 100', () => {
  const scans = [
    { expiry: '2028-01-21', dte: 700, atmOi: 40 },
    { expiry: '2027-06-18', dte: 500, atmOi: 120 },
    { expiry: '2027-03-19', dte: 400, atmOi: 800 },
  ];
  const picked = chooseLeapsScan(scans);
  assert.equal(picked.expiry, '2027-06-18');
  assert.equal(picked.oiPick, true);
  const fallback = chooseLeapsScan([{ expiry: '2028-01-21', dte: 700, atmOi: 10 }]);
  assert.equal(fallback.expiry, '2028-01-21');
  assert.equal(fallback.oiPick, false);
});
