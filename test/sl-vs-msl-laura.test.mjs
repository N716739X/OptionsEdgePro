import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  computeBottomConfidence,
  putCreditBand,
  breakevenGuidelineNote,
  MR_STRONG_BOTTOM,
  assertVerdictHeadlineOk,
  formatSma200VsPrice,
} from '../sl-vs-msl-laura.mjs';
import { pickDeepItmCall5050, pickMslPutSpread } from '../msl-app-pick.mjs';
import { computeSlVsMslVerdict } from '../sl-vs-msl-verdict.mjs';

test('strong bottom → SL eligible headline', () => {
  const b = computeBottomConfidence({
    mr: MR_STRONG_BOTTOM - 0.1,
    price: 100,
    sma200: 99,
    support: 80,
  });
  assert.equal(b.slEligible, true);
  const v = computeSlVsMslVerdict({
    mr: -2,
    price: 100,
    sma200: 99,
    support: 85,
    slNetDebit100: 5000,
    mslNetDebit100: 8000,
    slMaxLoss100: 20000,
    mslMaxLoss100: 9000,
    slBreakeven: 48,
    mslBreakeven: 52,
    slMargin100: 12000,
    mslMargin100: 3500,
    pnlSlAt20: -800,
    pnlMslAt20: -2000,
    pnlSlAt30: -1200,
    pnlMslAt30: -3500,
    ticker: 'XYZ',
  });
  assert.match(v.headlineTitle || v.headline, /SL fits|bottom confirmed/i);
  assert.equal(assertVerdictHeadlineOk(v.headlineTitle, v.headlineTagline), true);
  assert.equal(v.bottomConfidence.slEligible, true);
  assert.ok(v.winner === 'sl' || v.winner === 'close');
});

test('GOOG-like MR +0.20 above support → MSL fits / not chase SL', () => {
  const b = computeBottomConfidence({
    mr: 0.2,
    price: 278.61,
    sma200: 250,
    support: 260,
  });
  assert.equal(b.slEligible, false);
  assert.equal(b.leanMsl, true);

  const sma200 = 278.61 / (1 - 0.16);
  assert.match(formatSma200VsPrice(278.61, sma200, 'GOOG'), /16% below/);

  const v = computeSlVsMslVerdict({
    mr: 0.2,
    price: 278.61,
    sma200,
    support: 260,
    slNetDebit100: 2240,
    mslNetDebit100: 7438,
    slMaxLoss100: 30240,
    mslMaxLoss100: 12438,
    slBreakeven: 302.4,
    mslBreakeven: 304.38,
    pnlSlAt20: -500,
    pnlMslAt20: -2000,
    pnlSlAt30: -800,
    pnlMslAt30: -3500,
    ticker: 'GOOG',
  });
  assert.match(v.headlineTitle || v.headline, /MSL fits better/i);
  assert.doesNotMatch(v.headline, /MSL is better here/i);
  assert.match(v.headlineTagline, /below its 200-day average/i);
  assert.doesNotMatch(`${v.headlineTitle} — ${v.headlineTagline}`, /\?/);
  assert.equal(assertVerdictHeadlineOk(v.headlineTitle, v.headlineTagline), true);
  assert.ok(v.bullets.some((b) => /MM104/.test(b) && /MM82/.test(b)));
  assert.ok(v.bullets.length <= 4);
});

test('put-spread credit band thresholds', () => {
  assert.equal(putCreditBand(55).band, 'pass');
  assert.equal(putCreditBand(45).band, 'amber');
  assert.equal(putCreditBand(38).band, 'fail');
});

test('50/50 call pick prefers deep ITM ratio near 0.5', () => {
  const chain = {
    strike: [70, 80, 90],
    mid: [32, 42, 54],
    openInterest: [100, 500, 80],
  };
  const idx = pickDeepItmCall5050(chain, 100);
  assert.equal(idx, 1);
  const intr = 100 - 80;
  const r = intr / chain.mid[1];
  assert.ok(r >= 0.4 && r <= 0.6);
});

test('put spread pick requires ≥42% credit when possible', () => {
  const putChain = {
    strike: [100, 80],
    mid: [12, 2],
    openInterest: [100, 100],
  };
  const ps = pickMslPutSpread(putChain, 100);
  assert.ok(ps.boughtPutIdx >= 0);
  assert.ok(ps.putCreditPct >= 42);
});

test('breakeven guideline is warning-only above 10%', () => {
  const inside = breakevenGuidelineNote(8);
  assert.match(inside, /within ~10%/);
  const outside = breakevenGuidelineNote(14);
  assert.match(outside, /warning only/i);
  assert.match(outside, /warning only/i);
});