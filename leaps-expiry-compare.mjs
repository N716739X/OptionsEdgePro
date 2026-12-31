/**
 * Compare the two furthest LEAPS expirations for auto-pick (MSL / SL / LEAPS call).
 * SYNC: marketwatch-dev.html pickLeapsByGradeCompare
 */

export const MSL_LEAPS_MIN_DTE = 730; // > 2 years
export const SYNTH_LEAPS_MIN_DTE = 366; // > 1 year (existing SL LEAPS rule)
export const LEAPS_SCORE_TIE_POINTS = 1;
export const LEAPS_OI_CLEAR_RATIO = 1.5;

/** Tradeable-leg OI floors (match worker + MSL analyzer). */
export const MSL_OI_FLOOR_CALL = 10;
export const MSL_OI_FLOOR_PUT = 25;
export const SYNTH_OI_FLOOR = 100;
export const LEAPS_CALL_OI_FLOOR = 100;

export function filterExpiriesMinDte(expirations, minDte, dteFromStr, now) {
  const list = (Array.isArray(expirations) ? expirations : [])
    .map((exp) => ({ exp, dte: dteFromStr(exp, now) }))
    .filter((row) => row.dte != null && row.dte >= minDte)
    .sort((a, b) => b.dte - a.dte);
  return list.map((r) => r.exp);
}

export function topTwoExpiries(expirations, minDte, dteFromStr, now) {
  return filterExpiriesMinDte(expirations, minDte, dteFromStr, now).slice(0, 2);
}

/** Furthest listed expiration DTE, or null when none parse. */
export function maxListedDte(expirations, dteFromStr, now) {
  let max = null;
  for (const exp of Array.isArray(expirations) ? expirations : []) {
    const d = dteFromStr(exp, now);
    if (d != null && (max == null || d > max)) max = d;
  }
  return max;
}

/** User-facing message when no expiration meets minDte (e.g. ALAB short LEAPS list). */
export function noLeapsAvailabilityMessage(minDte, maxDte) {
  const min = Number(minDte);
  if (maxDte != null && Number.isFinite(Number(maxDte)) && Number(maxDte) < min) {
    return `No LEAPS ≥ ${min} DTE (furthest listed ${Math.round(Number(maxDte))}d)`;
  }
  if (maxDte == null) return 'No option expirations listed';
  return 'No LEAPS chain data';
}

/**
 * @param {'msl'|'synth'|'leaps'} strategy
 * @param {{ call?: number|null, put?: number|null, soldPut?: number|null, boughtPut?: number|null }} tradeLegOi
 * @returns {string|null} short reason e.g. "sold put OI 11"
 */
export function expiryOiRuleOutReason(strategy, tradeLegOi) {
  if (!tradeLegOi) return null;
  const strat = String(strategy || 'msl');
  if (strat === 'msl') {
    if (tradeLegOi.call != null && Number(tradeLegOi.call) < MSL_OI_FLOOR_CALL) {
      return `ITM call OI ${Math.round(Number(tradeLegOi.call))}`;
    }
    if (tradeLegOi.soldPut != null && Number(tradeLegOi.soldPut) < MSL_OI_FLOOR_PUT) {
      return `sold put OI ${Math.round(Number(tradeLegOi.soldPut))}`;
    }
    if (tradeLegOi.boughtPut != null && Number(tradeLegOi.boughtPut) < MSL_OI_FLOOR_PUT) {
      return `bought put OI ${Math.round(Number(tradeLegOi.boughtPut))}`;
    }
  } else if (strat === 'synth') {
    if (tradeLegOi.call != null && Number(tradeLegOi.call) < SYNTH_OI_FLOOR) {
      return `ATM call OI ${Math.round(Number(tradeLegOi.call))}`;
    }
    if (tradeLegOi.put != null && Number(tradeLegOi.put) < SYNTH_OI_FLOOR) {
      return `short put OI ${Math.round(Number(tradeLegOi.put))}`;
    }
  } else if (strat === 'leaps') {
    if (tradeLegOi.call != null && Number(tradeLegOi.call) < LEAPS_CALL_OI_FLOOR) {
      return `call OI ${Math.round(Number(tradeLegOi.call))}`;
    }
  }
  return null;
}

function gradeComparePair(longer, shorter) {
  const scoreLong = Number(longer.score);
  const scoreShort = Number(shorter.score);
  const tie = Math.abs(scoreLong - scoreShort) <= LEAPS_SCORE_TIE_POINTS
    || (longer.grade && shorter.grade && longer.grade === shorter.grade);

  let pick;
  let reason;
  if (!tie) {
    pick = scoreLong > scoreShort ? longer : shorter;
    reason = 'higher_grade';
  } else {
    const oiL = Number(longer.legOiSum) || 0;
    const oiS = Number(shorter.legOiSum) || 0;
    if (oiL >= oiS * LEAPS_OI_CLEAR_RATIO && oiL > oiS) {
      pick = longer;
      reason = 'similar_grade_more_oi';
    } else if (oiS >= oiL * LEAPS_OI_CLEAR_RATIO && oiS > oiL) {
      pick = shorter;
      reason = 'similar_grade_more_oi';
    } else {
      pick = longer;
      reason = 'similar_grade_longer';
    }
  }
  return {
    pick,
    compare: {
      candidates: [longer, shorter],
      pick,
      reason,
      longer,
      shorter,
    },
  };
}

/**
 * @param {Array<{expiry:string,dte:number,score:number,grade:string,legOiSum:number,tradeLegOi?:object}>} candidates
 * @param {{ strategy?: 'msl'|'synth'|'leaps' }} [options]
 */
export function pickLeapsByGradeCompare(candidates, options = {}) {
  const strategy = options.strategy || 'msl';
  const cs = (candidates || [])
    .filter((c) => c && c.expiry != null && Number.isFinite(Number(c.score)))
    .sort((a, b) => (Number(b.dte) || 0) - (Number(a.dte) || 0));
  if (!cs.length) return { pick: null, compare: null };

  const ruledOut = cs
    .map((c) => {
      const reason = expiryOiRuleOutReason(strategy, c.tradeLegOi);
      return reason ? { expiry: c.expiry, reason } : null;
    })
    .filter(Boolean);

  const viable = cs.filter((c) => !expiryOiRuleOutReason(strategy, c.tradeLegOi));

  if (cs.length === 1) {
    return {
      pick: cs[0],
      compare: { candidates: cs, reason: 'only_leap', pick: cs[0], ruledOut },
    };
  }

  const longer = cs[0];
  const shorter = cs[1];
  if (!shorter) {
    return {
      pick: longer,
      compare: { candidates: [longer], reason: 'only_leap', pick: longer, ruledOut },
    };
  }

  if (viable.length === 1) {
    const pick = viable[0];
    return {
      pick,
      compare: {
        candidates: [longer, shorter],
        pick,
        reason: 'ruled_out_thin_oi',
        ruledOut,
        longer,
        shorter,
      },
    };
  }

  const { pick, compare } = gradeComparePair(longer, shorter);
  if (ruledOut.length) compare.ruledOut = ruledOut;
  return { pick, compare };
}

function monthYearLabel(expiry, expiryDisplay) {
  if (!expiry) return '—';
  const disp = expiryDisplay ? expiryDisplay(expiry) : expiry;
  const dt = new Date(String(disp).slice(0, 10) + 'T12:00:00');
  if (Number.isNaN(dt.getTime())) return String(disp);
  return dt.toLocaleString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
}

function ruledOutCompareSuffix(compare, expiryDisplay) {
  if (!compare || !compare.ruledOut || !compare.ruledOut.length) return '';
  const parts = compare.ruledOut.map((ro) => {
    const lbl = monthYearLabel(ro.expiry, expiryDisplay);
    return `${lbl} ruled out: ${ro.reason}`;
  });
  return parts.length ? ` (${parts.join('; ')})` : '';
}

export function formatLeapsCompareSummary(compare, expiryDisplay) {
  if (!compare || !compare.candidates || compare.candidates.length < 2 || !compare.pick) return null;
  const longer = compare.candidates[0];
  const shorter = compare.candidates[1];
  if (!longer || !shorter) return null;
  const a = monthYearLabel(longer.expiry, expiryDisplay);
  const b = monthYearLabel(shorter.expiry, expiryDisplay);
  const pickLbl = monthYearLabel(compare.pick.expiry, expiryDisplay);
  const base = `Compared ${a} vs ${b}: picked ${pickLbl}`;
  const ruledSuffix = ruledOutCompareSuffix(compare, expiryDisplay);
  if (compare.reason === 'ruled_out_thin_oi') return `${base}${ruledSuffix}`;
  if (compare.reason === 'higher_grade') return `${base} (higher grade)${ruledSuffix}`;
  if (compare.reason === 'similar_grade_more_oi') {
    const win = compare.pick === longer ? longer : shorter;
    const lose = compare.pick === longer ? shorter : longer;
    const wOi = Math.round(Number(win.legOiSum) || 0);
    const lOi = Math.round(Number(lose.legOiSum) || 0);
    return `${base} (similar grade, more open interest: ${wOi.toLocaleString('en-US')} vs ${lOi.toLocaleString('en-US')})${ruledSuffix}`;
  }
  if (compare.reason === 'similar_grade_longer') return `${base} (similar grade, longer expiry)${ruledSuffix}`;
  return `${base}${ruledSuffix}`;
}

/** First expiry (farthest-first) with both call and put chains usable. */
export function pickLeapsFallbackExpiry(triedExpiries, chainsByExpiry) {
  const list = Array.isArray(triedExpiries) ? triedExpiries : [];
  for (const exp of list) {
    const row = chainsByExpiry && chainsByExpiry.get ? chainsByExpiry.get(exp) : null;
    if (!row) continue;
    const { callChain, putChain } = row;
    if (
      callChain && putChain
      && Array.isArray(callChain.strike) && callChain.strike.length
      && Array.isArray(putChain.strike) && putChain.strike.length
    ) {
      return { expiry: exp, callChain, putChain, fallback: true };
    }
  }
  return null;
}

export function formatLeapsCompareWhyLines(compare, expiryDisplay) {
  if (!compare || !compare.candidates || !compare.candidates.length) return [];
  const ruled = new Map((compare.ruledOut || []).map((r) => [r.expiry, r.reason]));
  return compare.candidates.map((c) => {
    const lbl = monthYearLabel(c.expiry, expiryDisplay);
    const grade = c.grade != null ? String(c.grade) : '—';
    const score = c.score != null ? String(c.score) : '—';
    const oi = Math.round(Number(c.legOiSum) || 0).toLocaleString('en-US');
    const ro = ruled.get(c.expiry);
  let text = `Grade ${grade} (${score} pts) · leg OI ${oi}`;
    if (ro) text += ` · ruled out: ${ro}`;
    return { label: lbl, text };
  });
}