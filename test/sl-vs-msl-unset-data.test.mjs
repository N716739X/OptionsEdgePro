import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  computeBottomConfidence,
  buildBottomConfidenceHeadline,
  formatMrForLaura,
  assertVerdictHeadlineOk,
} from '../sl-vs-msl-laura.mjs';
import { computeSlVsMslVerdict, SVS_MAX_VERDICT_BULLETS } from '../sl-vs-msl-verdict.mjs';

test('unset MR is not treated as 0 for bottom confidence', () => {
  const b = computeBottomConfidence({ mr: 0, mrKnown: false });
  assert.equal(b.mr, null);
  assert.equal(b.level, 'no_signal');
  assert.equal(b.mrKnown, false);

  const bStale = computeBottomConfidence({ mr: -2, mrStale: true, mrKnown: true });
  assert.equal(bStale.mr, null);
  assert.equal(bStale.level, 'no_signal');
});

test('SPCX-like headline: unset MR and no 200 SMA', () => {
  const bottom = computeBottomConfidence({
    mr: 0,
    mrKnown: false,
    price: 10,
    sma200: NaN,
  });
  const lead = buildBottomConfidenceHeadline(bottom, 'SPCX', 10, NaN);
  assert.match(lead.tagline, /MR not set yet/i);
  assert.doesNotMatch(lead.tagline, /\+0\.00|−0\.00/);
  assert.match(lead.tagline, /too new for a 200-day average/i);
  assert.equal(
    assertVerdictHeadlineOk(lead.title, lead.tagline),
    true,
  );

  const v = computeSlVsMslVerdict({
    ticker: 'SPCX',
    mr: 0,
    mrKnown: false,
    price: 10,
    sma200: null,
    slNetDebit100: 500,
    mslNetDebit100: 1200,
    slMaxLoss100: 5000,
    mslMaxLoss100: 3000,
    slBreakeven: 12,
    mslBreakeven: 13,
    costMultiple: 2.4,
    crossoverPrice: 5,
    crossoverMovePct: -50,
  });
  assert.match(v.headlineTagline, /MR not set yet/i);
  assert.match(v.detailParagraph, /MR is not set yet on SPCX/i);
  assert.match(v.detailParagraph, /too new for a 200-day average/i);
  assert.ok(v.bullets.length <= SVS_MAX_VERDICT_BULLETS);
});

test('formatMrForLaura never formats unknown MR as a number', () => {
  assert.match(formatMrForLaura(null), /not set yet/i);
  assert.match(formatMrForLaura(0, { mrKnown: false }), /not set yet/i);
});