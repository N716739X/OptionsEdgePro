/**
 * Laura A-grade MR gate for buy-side strategies (CSP / SL / MSL / accumulation letter cap).
 */

import { priceAtSupportOrSma, MR_BUY_A_ROW_LABEL } from './mr-tile-depth.mjs';

export { MR_BUY_A_ROW_LABEL };

export const MR_BUY_A_HEADLINE_NEED = 'need MR −2, or −1.5 at support';

export function finiteMr(v) {
  if (v == null || v === '') return null;
  const n = typeof v === 'number' ? v : Number(String(v).trim());
  return Number.isFinite(n) ? n : null;
}

/**
 * Fresh MR reading passes the buy-side A gate: MR ≤ −2, or MR ≤ −1.5 at support / 200 SMA.
 * @returns {boolean|null} null when MR is unset
 */
export function mrPassesBuyAGradeGate(mr, price, sma200, support) {
  const n = finiteMr(mr);
  if (n == null) return null;
  if (n <= -2) return true;
  if (n <= -1.5 && priceAtSupportOrSma(price, sma200, support)) return true;
  return false;
}

/** MR criterion pill for chain scoring (null when MR unset). */
export function mrBuyAGradeCriterion(mr, price, sma200, support) {
  const pass = mrPassesBuyAGradeGate(mr, price, sma200, support);
  if (pass === null) return null;
  return pass;
}