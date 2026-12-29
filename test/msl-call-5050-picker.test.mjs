import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  MSL_CALL_IE_TIE_GAP,
  pickDeepItmCall5050,
} from '../msl-app-pick.mjs';

/** NVDA-like LEAPS chain @ ~$140.31: 110≈55/45, 115≈50/50, 120≈41/59 → pick $115. */
function nvdaLikeChain() {
  const price = 140.31;
  const strike = [110, 115, 120];
  const mid = [
    (price - 110) / 0.55,
    (price - 115) / 0.50,
    (price - 120) / 0.41,
  ];
  return {
    price,
    chain: {
      strike,
      mid,
      openInterest: [5000, 800, 12000],
    },
  };
}

test('NVDA-like chain picks strike closest to 50/50 (115 not 120 on OI/debit)', () => {
  const { price, chain } = nvdaLikeChain();
  const idx = pickDeepItmCall5050(chain, price);
  assert.equal(idx, 1);
  assert.equal(chain.strike[idx], 115);
  const r = (price - 115) / chain.mid[1];
  assert.ok(Math.abs(r - 0.5) < 0.02);
});

test('tie-break uses OI then lower call debit only within ~2–3 I/E points', () => {
  assert.equal(MSL_CALL_IE_TIE_GAP, 0.03);
  const price = 100;
  const chain = {
    strike: [90, 91],
    mid: [20, (price - 91) / 0.49],
    openInterest: [50, 900],
  };
  const r0 = (price - 90) / chain.mid[0];
  const r1 = (price - 91) / chain.mid[1];
  assert.ok(Math.abs(r0 - r1) < MSL_CALL_IE_TIE_GAP);
  const idx = pickDeepItmCall5050(chain, price);
  assert.equal(idx, 1);
});