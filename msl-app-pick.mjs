/**
 * App strike picks for MSL compare/analyzer (Course 301 L3–L5, MM82).
 */

export const PUT_CREDIT_PASS = 50;
export const PUT_CREDIT_FLOOR = 42;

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

/** Short put ATM; long put for credit ≥42% of width (prefer ~20% width). */
export function pickMslPutSpread(putChain, price) {
  const strike = putChain.strike || [];
  const mid = putChain.mid || [];
  const oi = putChain.openInterest || [];
  let sIdx = -1;
  let sBest = Infinity;
  for (let i = 0; i < strike.length; i++) {
    if (strike[i] == null || mid[i] == null || mid[i] <= 0) continue;
    const d = Math.abs(strike[i] - price);
    if (d < sBest) {
      sBest = d;
      sIdx = i;
    }
  }
  if (sIdx < 0) return { soldPutIdx: -1, boughtPutIdx: -1, putCreditPct: null };
  const Sk = strike[sIdx];
  const Sm = mid[sIdx];
  const minW = price * 0.1;
  const maxW = price * 0.3;
  const targetW = price * 0.2;
  let best = null;
  for (let li = 0; li < strike.length; li++) {
    const Lk = strike[li];
    const Lm = mid[li];
    if (Lk == null || Lm == null || Lm <= 0 || Lk >= Sk) continue;
    const w = Sk - Lk;
    if (w < minW || w > maxW) continue;
    const c = {
      li,
      cr: ((Sm - Lm) / w) * 100,
      wdiff: Math.abs(w - targetW),
      oi: oi[li] != null ? oi[li] : 0,
    };
    if (!best) {
      best = c;
      continue;
    }
    const aOk = c.cr >= PUT_CREDIT_FLOOR;
    const bOk = best.cr >= PUT_CREDIT_FLOOR;
    if (aOk !== bOk) {
      if (aOk) best = c;
      continue;
    }
    if (Math.abs(c.wdiff - best.wdiff) > 1e-9) {
      if (c.wdiff < best.wdiff) best = c;
      continue;
    }
    if (c.cr !== best.cr) {
      if (c.cr > best.cr) best = c;
      continue;
    }
    if (c.oi > best.oi) best = c;
  }
  const putCreditPct = best ? best.cr : null;
  return best
    ? { soldPutIdx: sIdx, boughtPutIdx: best.li, putCreditPct }
    : { soldPutIdx: sIdx, boughtPutIdx: -1, putCreditPct: null };
}

/** Deep ITM call closest to ~50/50 intrinsic/extrinsic (OI-weighted). */
export function pickDeepItmCall5050(callChain, price) {
  function pick(lo, hi) {
    let idx = -1;
    let oiBest = -1;
    let dBest = Infinity;
    for (let i = 0; i < callChain.strike.length; i++) {
      const k = chainStrike(callChain, i);
      if (k == null || k >= price) continue;
      const mid = chainMid(callChain, i);
      if (mid == null) continue;
      const intr = price - k;
      const extr = mid - intr;
      if (extr <= 0) continue;
      const r = intr / mid;
      if (r < lo || r > hi) continue;
      const d = Math.abs(r - 0.5);
      const o = chainOi(callChain, i);
      if (o > oiBest || (o === oiBest && d < dBest)) {
        oiBest = o;
        dBest = d;
        idx = i;
      }
    }
    return idx;
  }
  let idx = pick(0.45, 0.55);
  if (idx < 0) idx = pick(0.4, 0.6);
  if (idx < 0) {
    let dB = Infinity;
    for (let i = 0; i < callChain.strike.length; i++) {
      const k = chainStrike(callChain, i);
      if (k == null || k >= price) continue;
      const mid = chainMid(callChain, i);
      if (mid == null) continue;
      const intr = price - k;
      const extr = mid - intr;
      if (extr <= 0) continue;
      const diff = Math.abs(intr / mid - 0.5);
      if (diff < dB) {
        dB = diff;
        idx = i;
      }
    }
  }
  return idx;
}