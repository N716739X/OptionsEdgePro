/**
 * Compare the two furthest LEAPS expirations for auto-pick (MSL / SL).
 * SYNC: marketwatch-dev.html pickLeapsByGradeCompare
 */

export const MSL_LEAPS_MIN_DTE = 730; // > 2 years
export const SYNTH_LEAPS_MIN_DTE = 366; // > 1 year (existing SL LEAPS rule)
export const LEAPS_SCORE_TIE_POINTS = 1;
export const LEAPS_OI_CLEAR_RATIO = 1.5;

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
 * @param {Array<{expiry:string,dte:number,score:number,grade:string,legOiSum:number}>} candidates
 */
export function pickLeapsByGradeCompare(candidates) {
  const cs = (candidates || [])
    .filter((c) => c && c.expiry != null && Number.isFinite(Number(c.score)))
    .sort((a, b) => (Number(b.dte) || 0) - (Number(a.dte) || 0));
  if (!cs.length) return { pick: null, compare: null };
  if (cs.length === 1) {
    return {
      pick: cs[0],
      compare: { candidates: cs, reason: 'only_leap', pick: cs[0] },
    };
  }
  const longer = cs[0];
  const shorter = cs[1];
  if (!shorter) {
    return {
      pick: longer,
      compare: { candidates: [longer], reason: 'only_leap', pick: longer },
    };
  }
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

function monthYearLabel(expiry, expiryDisplay) {
  if (!expiry) return '—';
  const disp = expiryDisplay ? expiryDisplay(expiry) : expiry;
  const dt = new Date(String(disp).slice(0, 10) + 'T12:00:00');
  if (Number.isNaN(dt.getTime())) return String(disp);
  return dt.toLocaleString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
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
  if (compare.reason === 'higher_grade') return `${base} (higher grade)`;
  if (compare.reason === 'similar_grade_more_oi') {
    const win = compare.pick === longer ? longer : shorter;
    const lose = compare.pick === longer ? shorter : longer;
    const wOi = Math.round(Number(win.legOiSum) || 0);
    const lOi = Math.round(Number(lose.legOiSum) || 0);
    return `${base} (similar grade, more open interest: ${wOi.toLocaleString('en-US')} vs ${lOi.toLocaleString('en-US')})`;
  }
  if (compare.reason === 'similar_grade_longer') return `${base} (similar grade, longer expiry)`;
  return base;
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
  return compare.candidates.map((c) => {
    const lbl = monthYearLabel(c.expiry, expiryDisplay);
    const grade = c.grade != null ? String(c.grade) : '—';
    const score = c.score != null ? String(c.score) : '—';
    const oi = Math.round(Number(c.legOiSum) || 0).toLocaleString('en-US');
    return { label: lbl, text: `Grade ${grade} (${score} pts) · leg OI ${oi}` };
  });
}