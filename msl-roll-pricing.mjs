/**
 * Laura Plan-a-roll pricing bands and roll timing (MSL / SL).
 */

export const LAURA_PUT_CREDIT_PASS_MIN = 0.55;
export const LAURA_PUT_CREDIT_AMBER_MIN = 0.50;
export const LAURA_CALL_DEBIT_PASS_MAX = 0.30;
export const LAURA_CALL_DEBIT_AMBER_MAX = 0.35;
export const LAURA_CALL_DEBIT_LEAPS_PASS_MAX = 0.32;
export const LEAPS_DTE_MIN = 365;

export const PLAN_ROLL_CHECKLIST_LABELS = {
  putCredit: 'Put credit 55–70% of strike change (Laura: ~50–60¢ on the dollar)',
  callDebit: 'Call debit ≤30% of strike change (≤35% only with strong conviction; LEAPS target ~30–32%)',
  rollDown: 'Roll down at support — 4H MR ≤ −2 or buy divergence',
  putRollUp: 'Roll puts up on strength — up day (price vs prior close) and/or at resistance',
};

/** @typedef {'pass'|'amber'|'fail'} RollPricingTier */

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function isLeapsDte(dte) {
  const d = num(dte);
  return d != null && d >= LEAPS_DTE_MIN;
}

/** Put roll down for credit — pct is credit / strike width (0–1 scale in caller, or 0–100 if pct>1). */
export function classifyPutCreditPct(pct) {
  let p = num(pct);
  if (p == null) return 'fail';
  if (p > 1 && p <= 100) p = p / 100;
  if (p < 0) return 'fail';
  if (p >= LAURA_PUT_CREDIT_PASS_MIN) return 'pass';
  if (p >= LAURA_PUT_CREDIT_AMBER_MIN) return 'amber';
  return 'fail';
}

/** Call roll down for debit — pct is debit / strike width. */
export function classifyCallDebitPct(pct, opts = {}) {
  let p = num(pct);
  if (p == null) return 'fail';
  if (p > 1 && p <= 100) p = p / 100;
  if (p < 0) return 'fail';
  const passMax = opts.isLeaps ? LAURA_CALL_DEBIT_LEAPS_PASS_MAX : LAURA_CALL_DEBIT_PASS_MAX;
  if (p <= passMax) return 'pass';
  if (p <= LAURA_CALL_DEBIT_AMBER_MAX) return 'amber';
  return 'fail';
}

export function rollLegPricingTier(leg, pct, dte) {
  return leg === 'put'
    ? classifyPutCreditPct(pct)
    : classifyCallDebitPct(pct, { isLeaps: isLeapsDte(dte) });
}

export function isRollPricingPass(tier) {
  return tier === 'pass';
}

/**
 * @param {{ leg: 'call'|'put', width: number, amount?: number, dte?: number, pct?: number|null }}
 */
export function annotateRollCandidatePricing(cand, { leg, width, dte }) {
  if (!cand) return cand;
  const w = num(width);
  const amt = num(cand.amount);
  let pct = cand.pct != null ? num(cand.pct) : null;
  if (pct != null && pct > 1) pct = pct / 100;
  if (pct == null && w != null && w > 0 && amt != null) pct = amt / w;
  const pricingTier = rollLegPricingTier(leg, pct, dte);
  cand.pct = pct != null && pct <= 1 ? pct * 100 : cand.pct;
  cand.pricingTier = pricingTier;
  cand.viable = isRollPricingPass(pricingTier);
  return cand;
}

export function ccUpDayFromChange(change) {
  if (change == null || change === '') return false;
  const c = num(change);
  return c != null && c > 0;
}

export function priceNearResistance(price, resistance, withinPct = 0.03) {
  const px = num(price);
  const r = num(resistance);
  if (px == null || r == null || r <= 0) return false;
  if (px >= r) return true;
  return (r - px) / r <= withinPct;
}

export function mslRollDownTimingOpen({ hasMR, mr, buyDivConfirmed }) {
  const mrVal = num(mr);
  const mrDeep = !!hasMR && mrVal != null && mrVal <= -2;
  return mrDeep || !!buyDivConfirmed;
}

export function mslPutRollUpTimingOpen({ change, price, resistance }) {
  return ccUpDayFromChange(change) || priceNearResistance(price, resistance);
}

/** Nominal Laura pass bands for labels (confluence no longer relaxes pricing). */
export function mslAdjustRuleThresholds(_mr, _confluence) {
  return {
    callMax: LAURA_CALL_DEBIT_PASS_MAX,
    putMin: LAURA_PUT_CREDIT_PASS_MIN,
    relaxed: false,
  };
}

/** Star nearest passing strike with OI ≥ 100; tiebreak cheaper debit / richer credit. */
export function pickMslRollStar(candidates, leg) {
  if (!Array.isArray(candidates) || !candidates.length) return null;
  const isPut = leg === 'put';
  const pool = candidates.filter((c) => c && c.viable && c.pricingTier === 'pass' && c.oi != null && c.oi >= 100);
  if (!pool.length) return null;
  pool.sort((a, b) => {
    if (b.strike !== a.strike) return b.strike - a.strike;
    if (isPut) return (b.pct ?? -Infinity) - (a.pct ?? -Infinity);
    return (a.pct ?? Infinity) - (b.pct ?? Infinity);
  });
  return pool[0];
}