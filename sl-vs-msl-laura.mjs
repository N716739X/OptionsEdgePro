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
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** MR is usable for bottom-confidence only when present and not stale/unset. */
export function mrReadingKnown(mr, { stale = false, mrKnown } = {}) {
  if (mrKnown === false || stale) return false;
  return num(mr) != null;
}

export function sma200Known(sma200) {
  const s = num(sma200);
  return s != null && s > 0;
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
  const known = mrReadingKnown(input.mr, {
    stale: !!input.mrStale,
    mrKnown: input.mrKnown,
  });
  const mr = known ? num(input.mr) : null;
  const hasSma = sma200Known(input.sma200);
  const atSma = hasSma && nearLevel(input.price, input.sma200, SMA_TOUCH_PCT);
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
    mrKnown: known,
    sma200Known: hasSma,
  };
}

export function formatMrForLaura(mr, { mrKnown, stale } = {}) {
  if (!mrReadingKnown(mr, { stale, mrKnown })) {
    return 'MR not set yet (Laura wants about −2)';
  }
  const n = num(mr);
  return `MR ${n >= 0 ? '+' : ''}${n.toFixed(2)}`;
}

export function formatSma200VsPrice(price, sma200, ticker) {
  const p = num(price);
  const s = num(sma200);
  const sym = ticker ? String(ticker).toUpperCase() : 'Price';
  if (!sma200Known(sma200)) {
    return `${sym} is too new for a 200-day average`;
  }
  if (nearLevel(p, s, SMA_TOUCH_PCT)) {
    return `${sym} is at/retesting the 200-day average`;
  }
  const pct = ((p - s) / s) * 100;
  const abs = Math.abs(pct).toFixed(0);
  if (pct > 0) return `${sym} is ${abs}% above its 200-day average`;
  return `${sym} is ${abs}% below its 200-day average`;
}

function mrLauraEntryHint(mr, { mrKnown, stale } = {}) {
  if (!mrReadingKnown(mr, { mrKnown, stale })) return '';
  const n = num(mr);
  if (n == null || n <= MR_STRONG_BOTTOM) return '';
  return ' (Laura wants about −2)';
}

function joinHeadlineClauses(parts) {
  const p = parts.filter(Boolean);
  if (!p.length) return 'bottom not confirmed.';
  if (p.length === 1) return `bottom not confirmed: ${p[0]}.`;
  return `bottom not confirmed: ${p[0]}, and ${p[1]}.`;
}

export const LAURA_BOTTOM_MSL_RULE_BULLET =
  'Laura uses an SL only when she is ~90–95% sure the bottom is in (MM104); without a perfect entry she often builds with an MSL for defined risk and roll levers (MM82).';

/** @returns {{ title: string, tagline: string, lauraBullets: string[], summaryLine: string }} */
export function buildBottomConfidenceHeadline(bottom, ticker, price, sma200) {
  const sym = ticker ? String(ticker).toUpperCase() : 'this name';
  const mrOpts = { mrKnown: bottom.mrKnown, stale: false };
  const mrTxt = formatMrForLaura(bottom.mr, mrOpts);
  const smaPlain = formatSma200VsPrice(price, sma200, ticker || sym);
  const mrHint = mrLauraEntryHint(bottom.mr, mrOpts);
  const mrClause = bottom.mrKnown
    ? `${mrTxt}${mrHint}`
    : mrTxt;

  if (bottom.waitChase) {
    return {
      title: 'Wait — Laura doesn\'t chase',
      tagline: `${mrClause} is stretched; ${sym} is not a fresh buy zone (MM80/MM83).`,
      lauraBullets: [
        'Laura waits for a better MR/structure read before new SLs or MSLs.',
      ],
      summaryLine: '',
    };
  }
  if (bottom.slEligible) {
    const tail = bottom.buyDivergence ? ', with buy divergence on the chart' : '';
    return {
      title: 'SL fits — bottom confirmed enough',
      tagline: `${mrTxt}${tail}; ${smaPlain}.`,
      lauraBullets: [LAURA_BOTTOM_MSL_RULE_BULLET],
      summaryLine: '',
    };
  }
  const tagline = joinHeadlineClauses([mrClause, smaPlain]);
  return {
    title: 'MSL fits better',
    tagline,
    lauraBullets: [LAURA_BOTTOM_MSL_RULE_BULLET],
    summaryLine: '',
  };
}

export function verdictHeadlineWordCount(title, tagline) {
  const line = `${title || ''} ${tagline || ''}`.trim();
  return line.split(/\s+/).filter(Boolean).length;
}

export function assertVerdictHeadlineOk(title, tagline, maxWords = 25) {
  const line = `${title || ''} — ${tagline || ''}`;
  if (/\?/.test(line)) return false;
  return verdictHeadlineWordCount(title, tagline) <= maxWords;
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