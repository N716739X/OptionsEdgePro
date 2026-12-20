import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  computeSlVsMslVerdict,
  expiryPnlMsl100,
  expiryPnlSl100,
  assertVerdictGrammarOk,
  assertVerdictHeadlineOk,
  EXTRA_COST_RATIO_MSL,
  SVS_MAX_VERDICT_BULLETS,
} from '../sl-vs-msl-verdict.mjs';

function assertNoBadConjunctions(verdict) {
  const blob = [verdict.headline, verdict.summaryLine, ...(verdict.bullets || [])].join(' ');
  assert.equal(assertVerdictGrammarOk(blob), true, `bad conjunctions in: ${blob}`);
}

test('MSL wins on cost when drawdowns ok (headline still reflects MR context)', () => {
  const vLean = computeSlVsMslVerdict({
    slNetDebit100: 1200,
    mslNetDebit100: 1500,
    slMaxLoss100: 20000,
    mslMaxLoss100: 8000,
    slBreakeven: 48,
    mslBreakeven: 49,
    slMargin100: 12000,
    mslMargin100: 3500,
    pnlSlAt20: -1500,
    pnlMslAt20: -1200,
    pnlSlAt30: -2200,
    pnlMslAt30: -2000,
    mr: 0.5,
    price: 100,
    sma200: 120,
  });
  assert.equal(vLean.winner, 'msl');
  assert.match(vLean.headlineTitle, /MSL fits better/i);
  assert.equal(assertVerdictHeadlineOk(vLean.headlineTitle, vLean.headlineTagline), true);
  assertNoBadConjunctions(vLean);
});

test('SL wins when MSL premium is high and breakeven worse', () => {
  const v2 = computeSlVsMslVerdict({
    slNetDebit100: 1000,
    mslNetDebit100: 5500,
    slMaxLoss100: 15000,
    mslMaxLoss100: 10000,
    slBreakeven: 40,
    mslBreakeven: 45,
    slMargin100: 9000,
    mslMargin100: 4000,
    pnlSlAt20: -800,
    pnlMslAt20: -2000,
    pnlSlAt30: -1200,
    pnlMslAt30: -3500,
    mr: -1.9,
    price: 38,
    sma200: 37,
  });
  assert.equal(v2.winner, 'sl');
  assertNoBadConjunctions(v2);
});

test('close call when trade-offs balance', () => {
  const v = computeSlVsMslVerdict({
    slNetDebit100: 2000,
    mslNetDebit100: 2800,
    slMaxLoss100: 10000,
    mslMaxLoss100: 8200,
    slBreakeven: 50,
    mslBreakeven: 53,
    slMargin100: 7000,
    mslMargin100: 5500,
    pnlSlAt20: -1200,
    pnlMslAt20: -1100,
    pnlSlAt30: -1800,
    pnlMslAt30: -1700,
  });
  assert.equal(v.winner, 'close');
  assert.match(v.headline, /MSL fits better|Close/i);
  assertNoBadConjunctions(v);
});

test('GOOG-like case must not say MSL is better when moderate drops favor SL', () => {
  const spot = 278.61;
  const slBe = 302.4;
  const mslLeg = {
    callStrike: 230,
    soldPutStrike: 280,
    boughtPutStrike: 230,
    netDebitPerShare: 74.38,
  };
  const at = (pct) => spot * (1 + pct / 100);
  const pnlSl20 = expiryPnlSl100(slBe, at(-20));
  const pnlSl30 = expiryPnlSl100(slBe, at(-30));
  const pnlMsl20 = expiryPnlMsl100(mslLeg, at(-20));
  const pnlMsl30 = expiryPnlMsl100(mslLeg, at(-30));
  assert.ok(pnlMsl20 < pnlSl20);
  assert.ok(pnlMsl30 < pnlSl30);

  const v = computeSlVsMslVerdict({
    slNetDebit100: 2240,
    mslNetDebit100: 7438,
    slMaxLoss100: 30240,
    mslMaxLoss100: 12438,
    slBreakeven: slBe,
    mslBreakeven: 304.38,
    slMargin100: 14000,
    mslMargin100: 5000,
    pnlSlAt20: pnlSl20,
    pnlMslAt20: pnlMsl20,
    pnlSlAt30: pnlSl30,
    pnlMslAt30: pnlMsl30,
    crossoverPrice: 178,
    crossoverMovePct: -36,
    costMultiple: 7438 / 2240,
    ticker: 'GOOG',
    mr: 0.2,
    price: spot,
    sma200: 250,
    support: 265,
  });
  assert.notEqual(v.winner, 'msl');
  assert.match(v.headlineTitle, /MSL fits better/i);
  assert.equal(assertVerdictHeadlineOk(v.headlineTitle, v.headlineTagline), true);
  assert.doesNotMatch(`${v.headlineTitle} — ${v.headlineTagline}`, /\?/);
  assert.ok(v.bullets.some((b) => /below \$178/i.test(b)));
  assert.ok(v.bullets.length <= SVS_MAX_VERDICT_BULLETS);
  assert.ok(!v.bullets.some((b) => /−20% and −30%|moderate-drop P\/L pull/i.test(b)));
  assertNoBadConjunctions(v);
  assert.match(v.detailParagraph, /moderate-drop|−20%|20%/i);
});

test('verdict top bullets never exceed cap', () => {
  const cases = [
    {
      slNetDebit100: 1200,
      mslNetDebit100: 1500,
      slMaxLoss100: 20000,
      mslMaxLoss100: 8000,
      slBreakeven: 48,
      mslBreakeven: 49,
      slMargin100: 12000,
      mslMargin100: 3500,
      pnlSlAt20: -1500,
      pnlMslAt20: -1200,
      pnlSlAt30: -2200,
      pnlMslAt30: -2000,
      mr: 0.5,
      price: 100,
      sma200: 120,
      costMultiple: 1.25,
      crossoverPrice: 30,
      crossoverMovePct: -70,
    },
    {
      slNetDebit100: 2240,
      mslNetDebit100: 7438,
      slMaxLoss100: 30240,
      mslMaxLoss100: 12438,
      slBreakeven: 302.4,
      mslBreakeven: 304.38,
      pnlSlAt20: -500,
      pnlMslAt20: -2000,
      crossoverPrice: 178,
      costMultiple: 3.3,
      mr: 0.2,
      price: 278.61,
      sma200: 331,
    },
  ];
  for (const c of cases) {
    const v = computeSlVsMslVerdict(c);
    assert.ok(
      v.bullets.length <= SVS_MAX_VERDICT_BULLETS,
      `expected ≤${SVS_MAX_VERDICT_BULLETS} bullets, got ${v.bullets.length}: ${v.bullets.join(' | ')}`,
    );
  }
});

test('missing cost data returns incomplete gracefully', () => {
  const v = computeSlVsMslVerdict({
    slMaxLoss100: 10000,
    mslMaxLoss100: 5000,
  });
  assert.equal(v.winner, 'incomplete');
  assert.equal(EXTRA_COST_RATIO_MSL, 0.4);
});

test('MSL summary never uses "but and" when margin is included', () => {
  const v = computeSlVsMslVerdict({
    slNetDebit100: 1200,
    mslNetDebit100: 1500,
    slMaxLoss100: 20000,
    mslMaxLoss100: 8000,
    slBreakeven: 48,
    mslBreakeven: 49,
    slMargin100: 12000,
    mslMargin100: 3500,
    pnlSlAt20: -1000,
    pnlMslAt20: -900,
    pnlSlAt30: -1500,
    pnlMslAt30: -1400,
  });
  assertNoBadConjunctions(v);
  if (v.winner === 'msl') {
    assert.doesNotMatch(v.summaryLine, /\bbut\s+and\b/i);
  }
});