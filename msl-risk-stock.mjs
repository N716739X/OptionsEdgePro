/** MSL max risk vs owning 100 shares (Laura ~50% target, amber to 55%). */

export const RISK_VS_STOCK_TARGET_PCT = 50;
export const RISK_VS_STOCK_AMBER_MAX_PCT = 55;

export function riskVsStockPctFromRiskPerShare(riskPerShare, price) {
  const r = Number(riskPerShare);
  const px = Number(price);
  if (!Number.isFinite(r) || !Number.isFinite(px) || px <= 0) return null;
  return (r / px) * 100;
}

/**
 * @returns {{ pass: boolean|null, amber: boolean }}
 */
export function evaluateRiskVsStockPct(pct) {
  if (pct == null || !Number.isFinite(Number(pct))) return { pass: null, amber: false };
  const p = Number(pct);
  if (p <= RISK_VS_STOCK_TARGET_PCT) return { pass: true, amber: false };
  if (p <= RISK_VS_STOCK_AMBER_MAX_PCT) return { pass: true, amber: true };
  return { pass: false, amber: false };
}

export function riskVsStockAmberMessage(pct) {
  if (pct == null || !Number.isFinite(Number(pct))) return null;
  const r = Math.round(Number(pct));
  return `Risk ${r}% of stock, slightly over Laura's ~50% target`;
}

/** c8 = risk vs stock (tiered) AND breakeven within 10%. */
export function mslRiskBePass(riskVsStockPct, breakevenWithin10) {
  const risk = evaluateRiskVsStockPct(riskVsStockPct);
  if (risk.pass == null || breakevenWithin10 == null) {
    if (risk.pass == null && breakevenWithin10 == null) return null;
    return false;
  }
  return risk.pass === true && breakevenWithin10 === true;
}