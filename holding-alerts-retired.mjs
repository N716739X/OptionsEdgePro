/**
 * Retired auto-created holding alert types (90/21 DTE and 10% short-option strike).
 * Shared by worker, browser sync, and tests.
 */

/** @param {{ type?: string, params?: object } | null | undefined} alert */
export function isRetiredAutoHoldingAlert(alert) {
  if (!alert || !alert.type) return false;
  const p = alert.params && typeof alert.params === 'object' ? alert.params : {};
  if (alert.type === 'option_dte') {
    const days = Number(p.days);
    if (days === 90 || days === 21) return true;
  }
  if (alert.type === 'option_near_strike_pct' && Number(p.pct) === 10) return true;
  return false;
}

/** Fingerprint shape matches holdingAlertFingerprint in holding-manage.mjs */
export function isRetiredHoldingAlertFingerprint(fp) {
  const parts = String(fp || '').split('|');
  if (parts.length < 4) return false;
  const type = parts[0];
  const paramStr = parts[3];
  if (type === 'option_dte' && (paramStr === 'days:90' || paramStr === 'days:21')) return true;
  if (type === 'option_near_strike_pct' && paramStr === 'pct:10') return true;
  return false;
}

/**
 * Remove retired auto alert rows (idempotent).
 * @param {D1Database} db
 * @param {string} [userId] - when set, scope to one user
 */
export async function purgeRetiredAutoHoldingAlertsDb(db, userId) {
  const sql = userId != null && userId !== ''
    ? 'SELECT id, type, params FROM holding_alerts WHERE user_id = ?'
    : 'SELECT id, type, params FROM holding_alerts';
  const rows = userId != null && userId !== ''
    ? await db.prepare(sql).bind(userId).all()
    : await db.prepare(sql).all();
  for (const row of (rows && rows.results) || []) {
    let params = {};
    try { params = JSON.parse(row.params || '{}'); } catch { params = {}; }
    if (!isRetiredAutoHoldingAlert({ type: row.type, params })) continue;
    await db.prepare('DELETE FROM holding_alerts WHERE id = ?').bind(row.id).run();
  }
}