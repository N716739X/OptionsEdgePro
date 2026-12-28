/**
 * A-grade desktop alert transition + daily dedupe (localStorage).
 * SYNC: keep transition/dedupe helpers aligned with marketwatch-dev.html.
 */

export const A_GRADE_DEDUPE_STORAGE = 'oep-a-grade-alerted-v1';
export const A_GRADE_PREFS_KEY = 'owp-a-grade-alerts';
export const LEGACY_ALERTS_PREFS_KEY = 'owp-alerts';

/** Letter A on holdings uses the same 85% bar as strategy scorecards. */
export const HOLDINGS_A_SCORE_MIN = 85;

export function localDayKey(date = new Date()) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

export function readDayDedupe(rawJson, dayKey) {
  if (!rawJson) return { day: dayKey, keys: {} };
  try {
    const o = JSON.parse(rawJson);
    if (!o || typeof o !== 'object' || o.day !== dayKey) return { day: dayKey, keys: {} };
    const keys = o.keys && typeof o.keys === 'object' ? o.keys : {};
    return { day: dayKey, keys: { ...keys } };
  } catch {
    return { day: dayKey, keys: {} };
  }
}

export function serializeDayDedupe(store) {
  return JSON.stringify({ day: store.day, keys: store.keys || {} });
}

/**
 * Fire when grade becomes A from something else (or first observation this session).
 * Daily dedupe skips repeats after reload the same calendar day.
 */
export function shouldFireAGradeAlert({ prevGrade, grade, alertKey, dayDedupeKeys }) {
  if (grade !== 'A') return false;
  if (prevGrade === 'A') return false;
  if (dayDedupeKeys && dayDedupeKeys[alertKey]) return false;
  return true;
}

export function markAGradeAlerted(store, alertKey) {
  if (!store.keys) store.keys = {};
  store.keys[alertKey] = true;
  return store;
}

export function holdingsHealthScoreToGrade(score) {
  if (score == null || !Number.isFinite(Number(score))) return '';
  const n = Number(score);
  if (n >= HOLDINGS_A_SCORE_MIN) return 'A';
  if (n >= 70) return 'B';
  if (n >= 55) return 'C';
  if (n >= 40) return 'D';
  return n >= 0 ? 'F' : '';
}

const STRATEGY_TITLES = {
  'put|income': 'CSP Income',
  'put|accumulation': 'CSP Accumulation',
  cc: 'CC',
  synth: 'SL',
  msl: 'MSL',
};

export function aGradeStrategyTitle(strategyKey, holdingStrategyBadge) {
  if (strategyKey.startsWith('holding|')) {
    const badge = holdingStrategyBadge || 'Holdings';
    return `${badge} Holdings`;
  }
  return STRATEGY_TITLES[strategyKey] || strategyKey;
}

export function formatAGradeNotificationTitle(ticker, strategyKey, holdingStrategyBadge) {
  const label = aGradeStrategyTitle(strategyKey, holdingStrategyBadge);
  return `${String(ticker || '').toUpperCase()} hit an A on ${label}`;
}

export function formatMrForNotification(mr) {
  if (mr == null || !Number.isFinite(Number(mr))) return null;
  const n = Math.round(Number(mr) * 10) / 10;
  const s = String(n);
  return n > 0 ? `+${s}` : s;
}

export function formatAGradeNotificationBody({ scorePct, mr, action }) {
  const parts = [];
  if (scorePct != null && Number.isFinite(Number(scorePct))) {
    parts.push(`Score ${Math.round(Number(scorePct))}`);
  }
  const mrStr = formatMrForNotification(mr);
  if (mrStr != null) parts.push(`MR ${mrStr}`);
  if (action) parts.push(String(action));
  return parts.join(' · ');
}

/**
 * @returns {{ fireKeys: string[], prevGrades: Record<string,string> }}
 */
export function computeAGradeTransitions({ prevGrades, gradesByKey, dayDedupeKeys }) {
  const prev = prevGrades || {};
  const nextPrev = { ...prev };
  const fireKeys = [];
  for (const [key, grade] of Object.entries(gradesByKey || {})) {
    if (
      shouldFireAGradeAlert({
        prevGrade: prev[key],
        grade,
        alertKey: key,
        dayDedupeKeys: dayDedupeKeys,
      })
    ) {
      fireKeys.push(key);
    }
    nextPrev[key] = grade;
  }
  return { fireKeys, prevGrades: nextPrev };
}

export function readAGradeAlertsPref(storage, notificationPermission) {
  try {
    let v = storage.getItem(A_GRADE_PREFS_KEY);
    if (v === null) v = storage.getItem(LEGACY_ALERTS_PREFS_KEY);
    if (v === null) return notificationPermission === 'granted';
    return v === '1';
  } catch {
    return false;
  }
}