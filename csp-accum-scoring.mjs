/**
 * CSP Accumulation-mode scoring (Course 201 L2/L5). Income mode stays on incomeDtePass.
 */

export const CSP_ACCUM_DTE_MIN = 30;
export const CSP_ACCUM_DTE_MAX = 90;
export const CSP_ACCUM_DTE_MILD_PLUS_MIN = 46;

export function accumulationDtePass(dte) {
  if (dte == null || !Number.isFinite(Number(dte))) return null;
  const n = Number(dte);
  return n >= CSP_ACCUM_DTE_MIN && n <= CSP_ACCUM_DTE_MAX;
}

export function accumulationDtePillDetail(dte) {
  if (dte == null || !Number.isFinite(Number(dte))) return '—';
  const n = Number(dte);
  let text = `${n} days`;
  if (n >= CSP_ACCUM_DTE_MILD_PLUS_MIN && n <= CSP_ACCUM_DTE_MAX) {
    text += ' · mild plus: longer DTE can mean a bigger credit';
  }
  return text;
}

export function cspPutEarningsPass(earningsRisk, accumulation) {
  if (earningsRisk === null) return null;
  if (accumulation) return true;
  return !earningsRisk;
}

/** @param {boolean|null} earningsRisk — true when earnings date is before expiry */
export function cspPutEarningsPillDetail(earningsRisk, accumulation, opts = {}) {
  if (earningsRisk === null) return '⚠ Verify — no date';
  if (accumulation) {
    return earningsRisk === false
      ? 'After earnings OK (ownership goal)'
      : 'Through earnings OK (ownership goal)';
  }
  if (earningsRisk === true) {
    const label = opts.earningsLabel;
    return label ? `Earnings: ${label}` : 'Earnings before expiry';
  }
  return 'Clear';
}