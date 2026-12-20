/**
 * Laura-aligned helpers for the SL vs MSL compare tab.
 * Sources: Course 301/302, Market Minutes (MM78, MM80, MM82–MM84, MM104, Rapid Fire NVDA 11/12).
 */

export const MR_STRONG_BOTTOM = -1.8;
export const MR_WEAK_BOTTOM = -1.3;
export const MR_OVERBOUGHT = 2;
export const PUT_CREDIT_PASS = 50;
export const PUT_CREDIT_FLOOR = 42;
export const RISK_VS_SL_GOAL_PCT = 50;
export const BE_GUIDELINE_PCT = 10;
export const SMA_TOUCH_PCT = 2.5;
export const SUPPORT_TOUCH_PCT = 2;

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function nearLevel(price, level, pctBand) {
  const p = num(price);
  const l = num(level);
  if (p == null || l == null || l <= 0) return false;
  return Math.abs(p - l) / l * 100 <= pctBand;
}

/**
 * @param {{
 *   mr?: number|null,
 *   price?: number|null,
 *   sma200?: number|null,
 *   support?: number|null,
 *   buyDivergence?: boolean,
 * }} input
 */
export function computeBottomConfidence(input) {
  const mr = num(input.mr);
  const atSma = nearLevel(input.price, input.sma200, SMA_TOUCH_PCT);
  const atSupport = nearLevel(input.price, input.support, SUPPORT_TOUCH_PCT);
  const atStructure = atSma || atSupport;
  const buyDiv = !!input.buyDivergence;

  let level = 'not_confirmed';
  if (mr == null) level = 'no_signal';
  else if (mr >= MR_OVERBOUGHT) level = 'overbought';
  else if (mr <= MR_STRONG_BOTTOM && atStructure) level = 'strong';
  else if (mr <= MR_STRONG_BOTTOM) level = 'weak_mr_only';
  else if (mr <= MR_WEAK_BOTTOM && atStructure && buyDiv) level = 'moderate';
  else if (mr <= MR_WEAK_BOTTOM) level = 'weak';

  const slEligible =
    level === 'strong' ||
    (level === 'moderate' && atStructure);

  const leanMsl =
    level === 'not_confirmed' ||
    level === 'weak' ||
    level === 'weak_mr_only' ||
    level === 'no_signal' ||
    level === 'overbought';

  const waitChase = level === 'overbought';

  return {
    level,
    slEligible,
    leanMsl,
    waitChase,
    atSma,
    atSupport,
    atStructure,
    buyDivergence: buyDiv,
    mr,
  };
}

export function formatMrForLaura(mr) {
  const n = num(mr);
  if (n == null) return 'no MR reading';
  return `MR ${n >= 0 ? '+' : ''}${n.toFixed(2)}`;
}

export function buildBottomConfidenceHeadline(bottom, ticker) {
  const sym = ticker ? String(ticker).toUpperCase() : 'this name';
  const mrTxt = formatMrForLaura(bottom.mr);
  const smaTxt = bottom.atSma ? 'yes' : 'no';
  const supTxt = bottom.atSupport ? 'at support' : 'not at support';

  if (bottom.waitChase) {
    return {
      headline: 'Wait — Laura doesn\'t chase',
      summaryLine: `${mrTxt} is stretched (MM80/MM83). Laura waits for a better entry before new SLs or MSLs on ${sym}.`,
    };
  }
  if (bottom.level === 'no_signal') {
    return {
      headline: 'MSL fits better',
      summaryLine: `Bottom not confirmed (${mrTxt}; at 200 SMA? ${smaTxt}). Laura uses SLs only when ~90–95% sure of the bottom (MM104) — otherwise MSL levers and defined risk (MM82).`,
    };
  }
  if (bottom.slEligible) {
    return {
      headline: 'SL fits — bottom confirmed enough',
      summaryLine: `${mrTxt}, ${bottom.atSma ? 'holding near the 200 SMA' : supTxt}${bottom.buyDivergence ? ', buy divergence noted' : ''}. Laura will use an SL when highly confident the bottom is in (MM104/MM82).`,
    };
  }
  return {
    headline: 'MSL fits better',
    summaryLine: `Bottom not confirmed (${mrTxt}; at 200 SMA? ${smaTxt}). Laura uses SLs only when ~90–95% sure of the bottom (MM104) — MSL when building long-term without a perfect entry (MM82).`,
  };
}

export function putCreditBand(pct) {
  const p = num(pct);
  if (p == null) return { band: 'unknown', label: '—' };
  if (p >= PUT_CREDIT_PASS) return { band: 'pass', label: `${p.toFixed(0)}% ✓ (≥50%)` };
  if (p >= PUT_CREDIT_FLOOR) return { band: 'amber', label: `${p.toFixed(0)}% ⚠ (42–50%)` };
  return { band: 'fail', label: `${p.toFixed(0)}% ✗ (<42%)` };
}

export function riskVsSlBand(mslMax, slMax) {
  const m = num(mslMax);
  const s = num(slMax);
  if (m == null || s == null || s <= 0) return { pct: null, label: '—' };
  const pct = (m / s) * 100;
  const ok = pct <= RISK_VS_SL_GOAL_PCT;
  return {
    pct,
    label: `${pct.toFixed(0)}% of SL max loss${ok ? ' ✓' : ' ⚠'} (Course 301: ~⅓–½)`,
  };
}

export function breakevenGuidelineNote(beDiffPct) {
  const p = num(beDiffPct);
  if (p == null) return null;
  if (p <= BE_GUIDELINE_PCT) {
    return `Course 301 guideline: MSL breakeven is ${p.toFixed(1)}% above the SL's (within ~10%).`;
  }
  return `Course 301 guideline: MSL breakeven is ${p.toFixed(1)}% above the SL's — above the ~10% comfort band (warning only, not a veto).`;
}

export const LAURA_MARGIN_BULLET =
  'SL needs more margin; MSL works for cash or limited-margin accounts (Course 301 L5; MM78; Rapid Fire NVDA 11/12). Fallback ladder: SL → MSL → 50/50 LEAP → stock.';

export const LAURA_MSL_LEVERS_BULLET =
  'When the bottom is not confirmed, Laura favors MSL for defined risk and roll levers rather than a full synthetic (MM82).';