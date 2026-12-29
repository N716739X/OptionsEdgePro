/**
 * App strike picks for MSL compare/analyzer (Course 301 L3–L5).
 * SYNC: marketwatch-dev.html mslPickPutSpread, worker scoreMslChains import.
 */

export const PUT_CREDIT_PASS = 50;
export const PUT_CREDIT_FLOOR = 42;
export const PUT_WIDTH_MAX_PCT = 0.20;

function chainStrike(chain, i) {
  return chain.strike?.[i] ?? null;
}
function chainMid(chain, i) {
  const m = chain.mid?.[i];
  return m != null && m > 0 ? m : null;
}
function chainOi(chain, i) {
  return chain.openInterest?.[i] ?? 0;
}

/** Listed short puts at or below spot: ATM (highest ≤ spot) and one strike lower. */
export function mslShortPutCandidateIndices(putChain, price) {
  const strike = putChain.strike || [];
  const mid = putChain.mid || [];
  const atOrBelow = [];
  for (let i = 0; i < strike.length; i++) {
    if (strike[i] == null || mid[i] == null || mid[i] <= 0) continue;
    if (Number(strike[i]) <= Number(price)) atOrBelow.push(i);
  }
  if (!atOrBelow.length) return [];
  atOrBelow.sort((a, b) => strike[b] - strike[a]);
  const out = [atOrBelow[0]];
  if (atOrBelow.length > 1) out.push(atOrBelow[1]);
  return out;
}

export function compareMslPutSpreadCandidates(a, b) {
  const aOk = a.cr >= PUT_CREDIT_FLOOR;
  const bOk = b.cr >= PUT_CREDIT_FLOOR;
  if (aOk !== bOk) return aOk ? -1 : 1;
  const a50 = a.cr >= PUT_CREDIT_PASS;
  const b50 = b.cr >= PUT_CREDIT_PASS;
  if (a50 !== b50) return a50 ? -1 : 1;
  const aDist = a.cr >= PUT_CREDIT_PASS ? a.cr - PUT_CREDIT_PASS : PUT_CREDIT_PASS - a.cr;
  const bDist = b.cr >= PUT_CREDIT_PASS ? b.cr - PUT_CREDIT_PASS : PUT_CREDIT_PASS - b.cr;
  if (Math.abs(aDist - bDist) > 1e-9) return aDist < bDist ? -1 : 1;
  if (a.w !== b.w) return a.w < b.w ? -1 : 1;
  if (a.spreadRisk !== b.spreadRisk) return a.spreadRisk < b.spreadRisk ? -1 : 1;
  if (a.oi !== b.oi) return a.oi > b.oi ? -1 : 1;
  if (a.sIdx !== b.sIdx) return strikeRank(a.sIdx, b.sIdx);
  return 0;
}

function strikeRank(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Short put at or one strike below spot; long put width ≤20% of price, credit ≥42% (prefer ~50%).
 */
export function pickMslPutSpread(putChain, price) {
  const strike = putChain.strike || [];
  const mid = putChain.mid || [];
  const oi = putChain.openInterest || [];
  const maxW = Number(price) * PUT_WIDTH_MAX_PCT;
  let best = null;
  let bestShort = -1;

  for (const sIdx of mslShortPutCandidateIndices(putChain, price)) {
    const Sk = strike[sIdx];
    const Sm = mid[sIdx];
    for (let li = 0; li < strike.length; li++) {
      const Lk = strike[li];
      const Lm = mid[li];
      if (Lk == null || Lm == null || Lm <= 0 || Lk >= Sk) continue;
      const w = Sk - Lk;
      if (w <= 0 || w > maxW) continue;
      const credit = Sm - Lm;
      const cr = (credit / w) * 100;
      if (cr < PUT_CREDIT_FLOOR) continue;
      const c = {
        li,
        sIdx,
        cr,
        w,
        wPct: (w / price) * 100,
        spreadRisk: w - credit,
        oi: oi[li] != null ? oi[li] : 0,
      };
      if (!best) {
        best = c;
        bestShort = sIdx;
        continue;
      }
      if (compareMslPutSpreadCandidates(c, best) < 0) {
        best = c;
        bestShort = sIdx;
      }
    }
  }

  const putCreditPct = best ? best.cr : null;
  return best
    ? {
      soldPutIdx: bestShort,
      boughtPutIdx: best.li,
      putCreditPct,
      spreadWidth: best.w,
      spreadWidthPct: best.wPct,
      soldPutStrike: strike[bestShort],
      boughtPutStrike: strike[best.li],
    }
    : { soldPutIdx: -1, boughtPutIdx: -1, putCreditPct: null };
}

/** Laura guideline: intrinsic share of deep-ITM call mid within 40–60% to pass; pick nearest 50/50. */
export const MSL_CALL_IE_PASS_LO = 0.40;
export const MSL_CALL_IE_PASS_HI = 0.60;
export const MSL_CALL_IE_IDEAL_LO = 0.45;
export const MSL_CALL_IE_IDEAL_HI = 0.55;
/** Tie-break only when two candidates’ intrinsic shares are within ~2–3 points of each other. */
export const MSL_CALL_IE_TIE_GAP = 0.03;

function deepItmCallCandidates(callChain, price, lo, hi) {
  const strike = callChain.strike || [];
  const cands = [];
  for (let i = 0; i < strike.length; i++) {
    const k = chainStrike(callChain, i);
    if (k == null || k >= price) continue;
    const mid = chainMid(callChain, i);
    if (mid == null) continue;
    const intr = price - k;
    const extr = mid - intr;
    if (extr <= 0) continue;
    const r = intr / mid;
    if (lo != null && hi != null && (r < lo || r > hi)) continue;
    cands.push({
      idx: i,
      r,
      dist: Math.abs(r - 0.5),
      oi: chainOi(callChain, i),
      callMid: mid,
    });
  }
  return cands;
}

function pickClosest5050Among(cands, tieGap = MSL_CALL_IE_TIE_GAP) {
  if (!cands.length) return -1;
  cands.sort((a, b) => a.dist - b.dist || a.idx - b.idx);
  const anchor = cands[0];
  const tied = cands.filter((c) => Math.abs(c.r - anchor.r) < tieGap);
  if (tied.length <= 1) return anchor.idx;
  tied.sort((a, b) => {
    if (b.oi !== a.oi) return b.oi - a.oi;
    return a.callMid - b.callMid;
  });
  return tied[0].idx;
}

/** Deep ITM call closest to ~50/50 intrinsic/extrinsic; OI then lower call debit only on near-ties. */
export function pickDeepItmCall5050(callChain, price) {
  if (!callChain?.strike?.length || price == null) return -1;
  let cands = deepItmCallCandidates(callChain, price, MSL_CALL_IE_IDEAL_LO, MSL_CALL_IE_IDEAL_HI);
  if (!cands.length) {
    cands = deepItmCallCandidates(callChain, price, MSL_CALL_IE_PASS_LO, MSL_CALL_IE_PASS_HI);
  }
  if (cands.length) return pickClosest5050Among(cands);
  cands = deepItmCallCandidates(callChain, price, null, null);
  return pickClosest5050Among(cands);
}