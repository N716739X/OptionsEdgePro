import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  GRADE_PTS,
  applyMrGate,
  ccStrikeSmaPass,
  cspBreakevenPass,
  gradeFromParts,
  incomeParts,
  mrPasses,
  mslLetterCaps,
  mslParts,
  mslWidthPass,
  scoreMslChains,
  scoreToGrade,
} from '../worker.js';

test('letter cutoffs match the dashboard: A 85, B 70, C 55, D 40', () => {
  assert.equal(scoreToGrade(85, 100), 'A');
  assert.equal(scoreToGrade(84.9, 100), 'B');
  assert.equal(scoreToGrade(70, 100), 'B');
  assert.equal(scoreToGrade(55, 100), 'C');
  assert.equal(scoreToGrade(40, 100), 'D');
  assert.equal(scoreToGrade(39, 100), 'F');
});

test('an A is blocked when MR is unset or failing, and allowed when it passes', () => {
  const structure = incomeParts({
    mrPass: null, sma: true, breakeven: true, earn: true, dte: true, prem: true, delta: true, deltaQuality: true,
  });
  const unset = gradeFromParts(structure, null, []);
  assert.equal(unset.grade, 'B');
  assert.equal(applyMrGate('A', null), 'B');
  assert.equal(applyMrGate('A', false), 'B');

  const failing = gradeFromParts(incomeParts({
    mrPass: false, sma: true, breakeven: true, earn: true, dte: true, prem: true, delta: true, deltaQuality: true,
  }), false, []);
  assert.equal(failing.grade, 'B');
  assert.notEqual(failing.grade, 'A');

  const passing = gradeFromParts(incomeParts({
    mrPass: true, sma: true, breakeven: true, earn: true, dte: true, prem: true, delta: true, deltaQuality: true,
  }), true, []);
  assert.equal(passing.grade, 'A');
  assert.equal(mrPasses(-2, 'bull'), true);
  assert.equal(mrPasses(-1.99, 'bull'), false);
  assert.equal(mrPasses(2, 'call'), true);
  assert.equal(mrPasses(1.99, 'call'), false);
  assert.equal(mrPasses(-1, 'bull', -1), true);
});

test('a manual MR save moves a perfect structure from a capped B to an A, and a clear puts it back', () => {
  function putGrade(mr) {
    const mrPass = mrPasses(mr, 'bull');
    return gradeFromParts(incomeParts({
      mrPass, sma: true, breakeven: true, earn: true, dte: true, prem: true, delta: true, deltaQuality: true,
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

test('covered-call 200 SMA passes only when the SMA is at or above the strike', () => {
  assert.equal(ccStrikeSmaPass(100, 105), true);
  assert.equal(ccStrikeSmaPass(100, 100), true);
  assert.equal(ccStrikeSmaPass(110, 105), false);
  assert.equal(ccStrikeSmaPass(null, 105), null);
});

test('CSP breakeven passes when strike minus premium is at or below the 200 SMA', () => {
  assert.equal(cspBreakevenPass(100, 3, 98), true);
  assert.equal(cspBreakevenPass(100, 3, 97), true);
  assert.equal(cspBreakevenPass(100, 2, 97), false);
  assert.equal(cspBreakevenPass(100, null, 98), null);
});

test('quality checks weigh half an OG rule', () => {
  assert.equal(GRADE_PTS.quality * 2, GRADE_PTS.og);
  assert.equal(GRADE_PTS.gate, GRADE_PTS.og * 2);
  const full = gradeFromParts(incomeParts({
    mrPass: true, sma: true, breakeven: true, earn: true, dte: true, prem: true, delta: true, deltaQuality: true,
  }), true, []);
  const premMiss = gradeFromParts(incomeParts({
    mrPass: true, sma: true, breakeven: true, earn: true, dte: true, prem: false, delta: true, deltaQuality: true,
  }), true, []);
  assert.equal(full.score - premMiss.score, GRADE_PTS.quality);
  assert.equal(full.total, premMiss.total);
  assert.equal(premMiss.grade, 'A');
});

test('MSL width scores only at 20% or less, and breakeven-within-10 is a scored OG point', () => {
  assert.equal(mslWidthPass(20, 100), true);
  assert.equal(mslWidthPass(20.01, 100), false);
  assert.equal(mslWidthPass(30, 100), false);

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
  assert.equal(tight.c10, true);
  assert.equal(tight.c11 === true || tight.c11 === false, true);

  const putWide = {
    strike: [70, 100],
    mid: [2, 16],
    openInterest: [400, 900],
  };
  const wide = scoreMslChains(price, -2.5, '2028-01-21', 700, callChain, putWide, 200);
  assert.equal(wide.c10, false);
  const withWidth = gradeFromParts(mslParts({
    mrPass: true, credit: true, risk: true, ie: true, dte: true, debit: true, prem: true, width: true, be10: true,
  }), true, []);
  const widthMiss = gradeFromParts(mslParts({
    mrPass: true, credit: true, risk: true, ie: true, dte: true, debit: true, prem: true, width: false, be10: true,
  }), true, []);
  assert.equal(withWidth.score - widthMiss.score, GRADE_PTS.og);

  const gateFail = gradeFromParts(mslParts({
    mrPass: true, credit: false, risk: true, ie: true, dte: true, debit: true, prem: true, width: true, be10: true,
  }), true, mslLetterCaps({ creditPass: false, riskPass: true, riskVsStock: 40, threeXFail: false }));
  assert.equal(gateFail.grade, 'D');
});
