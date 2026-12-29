/**
 * Laura deep-ITM call intrinsic/extrinsic grading (OG +2 pill).
 * SYNC: marketwatch-dev.html mslEvaluateCallIntrinsicExtrinsic, worker scoreMslChains.
 */

export const MSL_CALL_IE_IDEAL_LO = 0.45;
export const MSL_CALL_IE_IDEAL_HI = 0.55;
export const MSL_CALL_IE_PASS_LO = 0.40;
export const MSL_CALL_IE_PASS_HI = 0.60;

export const MSL_CALL_IE_CRITERION_LABEL = 'Call near 50/50 intrinsic/extrinsic (Laura)';
export const MSL_CALL_IE_AMBER_MSG = "off Laura's 50/50 target";

/**
 * @param {number|null|undefined} ratio intrinsic / call mid (0–1)
 * @returns {{ pass: boolean|null, amber: boolean }}
 */
export function evaluateCallIntrinsicExtrinsic(ratio) {
  if (ratio == null || !Number.isFinite(Number(ratio))) return { pass: null, amber: false };
  const r = Number(ratio);
  if (r < MSL_CALL_IE_PASS_LO || r > MSL_CALL_IE_PASS_HI) return { pass: false, amber: false };
  if (r >= MSL_CALL_IE_IDEAL_LO && r <= MSL_CALL_IE_IDEAL_HI) return { pass: true, amber: false };
  return { pass: true, amber: true };
}

/** Boolean OG pill pass (amber band still counts as pass). */
export function callIntrinsicExtrinsicPass(ratio) {
  return evaluateCallIntrinsicExtrinsic(ratio).pass;
}