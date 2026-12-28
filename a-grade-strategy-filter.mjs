/**
 * Per-strategy A-grade alert filter (client + server). SYNC: marketwatch-dev.html
 */

export const A_GRADE_STRATEGIES_STORAGE_KEY = 'owp-a-grade-alert-strategies';

/** Every strategy id that can fire an A-grade alert in the app today. */
export const A_GRADE_STRATEGY_OPTIONS = [
  { id: 'put|income', label: 'CSP Income' },
  { id: 'put|accumulation', label: 'CSP Accumulation' },
  { id: 'cc', label: 'Covered Calls' },
  { id: 'synth', label: 'Synthetic Long (SL)' },
  { id: 'msl', label: 'Modified Synthetic Long (MSL)' },
  { id: 'holding|CSP', label: 'My Holdings — Cash-Secured Puts' },
  { id: 'holding|CC', label: 'My Holdings — Covered Calls' },
  { id: 'holding|SL', label: 'My Holdings — Synthetic Long (SL)' },
  { id: 'holding|MSL', label: 'My Holdings — MSL' },
  { id: 'holding|Collar', label: 'Collars' },
];

const VALID_IDS = new Set(A_GRADE_STRATEGY_OPTIONS.map((o) => o.id));

export function allAGradeStrategyIds() {
  return A_GRADE_STRATEGY_OPTIONS.map((o) => o.id);
}

export function resolveAlertStrategyId(payload) {
  if (!payload) return '';
  const sk = String(payload.strategyKey || '');
  if (sk.startsWith('holding|')) {
    const badge = payload.holdingBadge || payload.holdingStrategy;
    return badge ? `holding|${badge}` : sk;
  }
  return sk;
}

/**
 * @param {string[]|null|undefined} selected — null/undefined means all strategies
 * @returns {boolean}
 */
export function isAlertStrategyEnabled(selected, strategyId) {
  const id = String(strategyId || '');
  if (!id) return false;
  if (selected == null) return true;
  if (!Array.isArray(selected)) return true;
  if (selected.length === 0) return false;
  return selected.includes(id);
}

export function hasAnyAlertStrategySelected(selected) {
  if (selected == null) return true;
  return Array.isArray(selected) && selected.length > 0;
}

export function normalizeStrategiesForStorage(selected) {
  if (selected == null) return null;
  if (!Array.isArray(selected)) return null;
  const uniq = [...new Set(selected.filter((id) => VALID_IDS.has(id)))];
  if (uniq.length === 0) return [];
  if (uniq.length >= VALID_IDS.size) {
    const all = allAGradeStrategyIds();
    if (all.every((id) => uniq.includes(id))) return null;
  }
  return uniq;
}

export function parseStrategiesJson(raw) {
  if (raw == null || raw === '') return { ok: true, strategies: null };
  if (Array.isArray(raw)) return validateStrategiesArray(raw);
  if (typeof raw !== 'string') return { ok: false, error: 'strategies must be a JSON array' };
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return { ok: false, error: 'strategies must be a JSON array' };
    return validateStrategiesArray(parsed);
  } catch {
    return { ok: false, error: 'strategies must be valid JSON' };
  }
}

export function validateStrategiesArray(arr) {
  const out = [];
  for (const item of arr) {
    const id = String(item);
    if (!VALID_IDS.has(id)) return { ok: false, error: `Unknown strategy: ${id}` };
    if (!out.includes(id)) out.push(id);
  }
  const stored = out.length === 0 ? [] : normalizeStrategiesForStorage(out);
  return { ok: true, strategies: stored, strategiesJson: stored == null ? null : JSON.stringify(stored) };
}

export function serializeStrategiesColumn(strategies) {
  if (strategies == null) return null;
  if (!Array.isArray(strategies)) return null;
  if (strategies.length === 0) return '[]';
  const norm = normalizeStrategiesForStorage(strategies);
  return norm == null ? null : JSON.stringify(norm);
}

export function strategiesFromPrefsColumn(raw) {
  const parsed = parseStrategiesJson(raw);
  return parsed.ok ? parsed.strategies : null;
}