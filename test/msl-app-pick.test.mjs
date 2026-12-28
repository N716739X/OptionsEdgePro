import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  PUT_WIDTH_MAX_PCT,
  mslShortPutCandidateIndices,
  pickMslPutSpread,
} from '../msl-app-pick.mjs';

/** LRCX-like chain: spot 185.71, $10 ladder — old picker wrongly sold 190P. */
function lrcxPutChain() {
  const strike = [120, 130, 140, 150, 160, 170, 180, 190, 200];
  const mid = [0.8, 1.2, 2.5, 3.8, 5.5, 8, 11, 14.5, 19];
  return { strike, mid, openInterest: strike.map(() => 200) };
}

test('short put candidates never include strikes above spot', () => {
  const chain = lrcxPutChain();
  const spot = 185.71;
  const idxs = mslShortPutCandidateIndices(chain, spot);
  assert.equal(idxs.length, 2);
  assert.equal(chain.strike[idxs[0]], 180);
  assert.equal(chain.strike[idxs[1]], 170);
  idxs.forEach((i) => assert.ok(chain.strike[i] <= spot));
});

test('LRCX-like picker sells at or below spot with ≤20% width and ≥42% credit', () => {
  const chain = lrcxPutChain();
  const spot = 185.71;
  const tuned = {
    strike: chain.strike,
    openInterest: chain.openInterest,
    mid: [1, 1.5, 2, 2.8, 3.5, 14, 18, 20, 25],
  };
  const ps = pickMslPutSpread(tuned, spot);
  assert.ok(ps.soldPutIdx >= 0);
  assert.ok(ps.boughtPutIdx >= 0);
  assert.ok(tuned.strike[ps.soldPutIdx] <= spot, 'short put must not be above spot');
  const w = tuned.strike[ps.soldPutIdx] - tuned.strike[ps.boughtPutIdx];
  assert.ok(w / spot <= PUT_WIDTH_MAX_PCT + 1e-9);
  assert.ok(ps.putCreditPct >= 42);
  assert.equal(tuned.strike[ps.soldPutIdx], 180);
  assert.equal(tuned.strike[ps.boughtPutIdx], 150);
});

test('picker rejects ITM short put even when it is nearest absolute strike', () => {
  const putChain = {
    strike: [170, 180, 190],
    mid: [6, 10, 13],
    openInterest: [100, 100, 100],
  };
  const spot = 185.71;
  const ps = pickMslPutSpread(
    {
      ...putChain,
      mid: [7, 15, 4],
    },
    spot,
  );
  assert.ok(ps.soldPutIdx >= 0);
  assert.ok(putChain.strike[ps.soldPutIdx] <= spot);
  assert.notEqual(putChain.strike[ps.soldPutIdx], 190);
});