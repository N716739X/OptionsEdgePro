/**
 * Auto-apply Laura + bundled safety alert presets on My Holdings load.
 */

import { holdingAlertFingerprint, lauraHoldingAlertPresets, planLauraHoldingAlerts } from './holding-manage.mjs';
import { isRetiredAutoHoldingAlert, isRetiredHoldingAlertFingerprint } from './holding-alerts-retired.mjs';

export const LAURA_ALERTS_AUTO_KEY = 'oep_laura_alerts_auto';
export const LAURA_ALERTS_DISMISSED_KEY = 'oep_laura_alert_dismissed_fps';

const AUTO_STRATEGIES = new Set(['CSP', 'CC', 'SL', 'MSL', 'Collar']);

/** @param {Storage|null} storage */
export function lauraAlertsAutoEnabled(storage) {
  if (!storage) return true;
  try {
    const v = storage.getItem(LAURA_ALERTS_AUTO_KEY);
    if (v == null) return true;
    return v === '1' || v === 'true';
  } catch (e) {
    return true;
  }
}

/** @param {Storage|null} storage @param {boolean} on */
export function setLauraAlertsAutoEnabled(storage, on) {
  if (!storage) return;
  try { storage.setItem(LAURA_ALERTS_AUTO_KEY, on ? '1' : '0'); } catch (e) { /* ignore */ }
}

/** @param {Storage|null} storage @returns {Set<string>} */
export function loadDismissedLauraFingerprints(storage) {
  const set = new Set();
  if (!storage) return set;
  try {
    const raw = storage.getItem(LAURA_ALERTS_DISMISSED_KEY);
    if (!raw) return set;
    const arr = JSON.parse(raw);
    if (Array.isArray(arr)) arr.forEach((fp) => { if (fp) set.add(String(fp)); });
  } catch (e) { /* ignore */ }
  return set;
}

/** @param {Storage|null} storage @param {string} fingerprint */
export function dismissLauraAlertFingerprint(storage, fingerprint) {
  if (!storage || !fingerprint) return;
  const set = loadDismissedLauraFingerprints(storage);
  set.add(String(fingerprint));
  try { storage.setItem(LAURA_ALERTS_DISMISSED_KEY, JSON.stringify([...set])); } catch (e) { /* ignore */ }
}

/** Drop dismissed fingerprints for retired auto alert types (browser storage cleanup). */
export function pruneDismissedLauraFingerprints(storage) {
  if (!storage) return;
  const set = loadDismissedLauraFingerprints(storage);
  if (!set.size) return;
  let changed = false;
  for (const fp of [...set]) {
    if (isRetiredHoldingAlertFingerprint(fp)) {
      set.delete(fp);
      changed = true;
    }
  }
  if (!changed) return;
  try { storage.setItem(LAURA_ALERTS_DISMISSED_KEY, JSON.stringify([...set])); } catch (e) { /* ignore */ }
}

/**
 * @param {object[]} groups
 * @param {object[]} existingAlerts
 * @param {Set<string>} dismissed
 * @returns {Array<{ preset: object, fingerprint: string, body: object }>}
 */
export function planAutoLauraAlertCreates(groups, existingAlerts, dismissed) {
  const toCreate = [];
  const seen = new Set();
  for (const group of groups || []) {
    if (!AUTO_STRATEGIES.has(group.strategy)) continue;
    const presets = lauraHoldingAlertPresets(group).filter((p) => !isRetiredAutoHoldingAlert(p.body));
    const plan = planLauraHoldingAlerts(presets, existingAlerts || []);
    for (const preset of plan.toCreate) {
      if (isRetiredAutoHoldingAlert(preset.body)) continue;
      const fp = holdingAlertFingerprint(preset.body);
      if (dismissed && dismissed.has(fp)) continue;
      if (seen.has(fp)) continue;
      seen.add(fp);
      toCreate.push({ preset, fingerprint: fp, body: preset.body });
    }
  }
  return toCreate;
}

/**
 * @param {object} group
 * @param {object[]} existingAlerts
 */
export function countLauraAlertsForGroup(group, existingAlerts) {
  const presets = lauraHoldingAlertPresets(group);
  let active = 0;
  for (const p of presets) {
    const fp = holdingAlertFingerprint(p.body);
    const have = (existingAlerts || []).some((a) => {
      if (a.armed === false || a.armed === 0) return false;
      return holdingAlertFingerprint({
        type: a.type,
        symbol: a.symbol,
        positionId: a.positionId,
        params: a.params,
      }) === fp;
    });
    if (have) active += 1;
  }
  return { active, total: presets.length };
}