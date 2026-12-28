/**
 * Opt-in A-grade SMS alerts (client-triggered send, Twilio outbound).
 */

import {
  isAlertStrategyEnabled,
  parseStrategiesJson,
  serializeStrategiesColumn,
  strategiesFromPrefsColumn,
} from './a-grade-strategy-filter.mjs';

export const SMS_DAILY_CAP = 10;

export function twilioConfigured(env) {
  if (!env) return false;
  const sid = env.TWILIO_ACCOUNT_SID;
  const token = env.TWILIO_AUTH_TOKEN;
  const from = env.TWILIO_FROM;
  const ms = env.TWILIO_MESSAGING_SERVICE_SID;
  return !!(sid && token && (from || ms));
}

export function normalizeUsPhoneE164(input) {
  const raw = String(input || '').trim();
  if (!raw) return null;
  const digits = raw.replace(/\D/g, '');
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits[0] === '1') return `+${digits}`;
  if (raw.startsWith('+') && digits.length >= 11 && digits.length <= 15) return `+${digits}`;
  return null;
}

export function phoneLast4(e164) {
  if (!e164) return null;
  const d = String(e164).replace(/\D/g, '');
  return d.length >= 4 ? d.slice(-4) : null;
}

export function smsProfileStatus(prefs) {
  if (!prefs || !prefs.phone_e164 || !prefs.consent_at) return 'not_configured';
  if (!prefs.enabled) return 'off';
  return 'on';
}

export function validateSmsSettingsBody(body) {
  const enabled = !!body?.enabled;
  const consent = !!body?.consent;
  const phoneRaw = body?.phone;
  const hasPhoneInput = phoneRaw != null && String(phoneRaw).trim() !== '';
  const phone = hasPhoneInput ? normalizeUsPhoneE164(phoneRaw) : null;
  if (hasPhoneInput && !phone) return { ok: false, error: 'Enter a valid US mobile number' };
  if (enabled && (!consent || !phone)) {
    return { ok: false, error: 'Phone and consent are required to turn on text alerts' };
  }
  return { ok: true, phone, consent, enabled };
}

export function validateSmsSendBody(body) {
  const alertKey = String(body?.alertKey || '').trim();
  const ticker = String(body?.ticker || '').trim().toUpperCase();
  const strategyLabel = String(body?.strategyLabel || '').trim();
  const strategyId = String(body?.strategyId || '').trim();
  if (!alertKey || alertKey.length > 200) return { ok: false, error: 'alertKey required' };
  if (!ticker || ticker.length > 12) return { ok: false, error: 'ticker required' };
  if (!strategyLabel || strategyLabel.length > 80) return { ok: false, error: 'strategyLabel required' };
  if (!strategyId || strategyId.length > 80) return { ok: false, error: 'strategyId required' };
  const score = body?.score;
  const mr = body?.mr;
  const scoreNum = score == null || score === '' ? null : Number(score);
  const mrNum = mr == null || mr === '' ? null : Number(mr);
  if (scoreNum != null && !Number.isFinite(scoreNum)) return { ok: false, error: 'invalid score' };
  if (mrNum != null && !Number.isFinite(mrNum)) return { ok: false, error: 'invalid mr' };
  return { ok: true, alertKey, ticker, strategyLabel, strategyId, score: scoreNum, mr: mrNum };
}

export function evaluateSmsStrategyAllowed(prefs, strategyId) {
  const selected = strategiesFromPrefsColumn(prefs?.strategies);
  if (!isAlertStrategyEnabled(selected, strategyId)) return { ok: false, reason: 'strategy_filtered' };
  return { ok: true };
}

export function formatSmsAGradeMessage({ ticker, strategyLabel, score, mr }) {
  let tail = '';
  if (score != null && Number.isFinite(score)) tail += `score ${Math.round(Number(score))}`;
  if (mr != null && Number.isFinite(Number(mr))) {
    const n = Math.round(Number(mr) * 10) / 10;
    const s = n > 0 ? `+${n}` : String(n);
    tail += (tail ? ', ' : '') + `MR ${s}`;
  }
  const core = `${String(ticker).toUpperCase()} hit an A on ${strategyLabel}`;
  return tail
    ? `OptionsEdge Pro: ${core} (${tail}). Reply STOP to opt out.`
    : `OptionsEdge Pro: ${core}. Reply STOP to opt out.`;
}

export function smsSendDedupeDayKey(alertKey) {
  const parts = String(alertKey || '').split('|');
  const maybeDay = parts[parts.length - 1];
  if (/^\d{4}-\d{2}-\d{2}$/.test(maybeDay)) return maybeDay;
  return null;
}

export function buildSmsDedupeRowKey(alertKey) {
  return String(alertKey || '').trim();
}

/**
 * @param {object} opts
 * @param {boolean} opts.twilioOk
 * @param {object|null} opts.prefs
 * @param {number} opts.sentTodayCount
 * @param {boolean} opts.alreadySent
 */
export function evaluateSmsSendGate({ twilioOk, prefs, sentTodayCount, alreadySent }) {
  if (!twilioOk) return { ok: false, reason: 'sms_not_configured' };
  if (!prefs || !prefs.phone_e164 || !prefs.consent_at) return { ok: false, reason: 'not_configured' };
  if (!prefs.enabled) return { ok: false, reason: 'disabled' };
  if (alreadySent) return { ok: false, reason: 'deduped' };
  if (sentTodayCount >= SMS_DAILY_CAP) return { ok: false, reason: 'daily_cap' };
  return { ok: true };
}

export async function ensureSmsAlertsSchema(db) {
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS user_sms_alert_prefs (
      user_id TEXT PRIMARY KEY,
      phone_e164 TEXT,
      consent_at INTEGER,
      enabled INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL
    )`,
  ).run();
  await db.prepare(
    'CREATE INDEX IF NOT EXISTS idx_user_sms_phone ON user_sms_alert_prefs(phone_e164)',
  ).run().catch(() => {});
  await db.prepare('ALTER TABLE user_sms_alert_prefs ADD COLUMN strategies TEXT').run().catch(() => {});
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS sms_a_grade_sent (
      user_id TEXT NOT NULL,
      day TEXT NOT NULL,
      alert_key TEXT NOT NULL,
      sent_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, day, alert_key)
    )`,
  ).run();
}

export async function loadSmsPrefs(db, userId) {
  return db.prepare(
    'SELECT phone_e164, consent_at, enabled, strategies, updated_at FROM user_sms_alert_prefs WHERE user_id = ?',
  ).bind(userId).first();
}

export async function saveSmsStrategiesOnly(db, userId, strategiesJson, nowMs, existing) {
  if (existing) {
    await db.prepare(
      'UPDATE user_sms_alert_prefs SET strategies = ?, updated_at = ? WHERE user_id = ?',
    ).bind(strategiesJson, nowMs, userId).run();
    return;
  }
  await db.prepare(
    `INSERT INTO user_sms_alert_prefs (user_id, phone_e164, consent_at, enabled, strategies, updated_at)
     VALUES (?, NULL, NULL, 0, ?, ?)`,
  ).bind(userId, strategiesJson, nowMs).run();
}

export async function countSmsSentForDay(db, userId, day) {
  const row = await db.prepare(
    'SELECT COUNT(*) AS c FROM sms_a_grade_sent WHERE user_id = ? AND day = ?',
  ).bind(userId, day).first();
  return row && row.c != null ? Number(row.c) : 0;
}

export async function smsAlreadySent(db, userId, day, alertKey) {
  const row = await db.prepare(
    'SELECT 1 AS x FROM sms_a_grade_sent WHERE user_id = ? AND day = ? AND alert_key = ?',
  ).bind(userId, day, alertKey).first();
  return !!row;
}

export async function recordSmsSent(db, userId, day, alertKey, nowMs) {
  await db.prepare(
    'INSERT OR IGNORE INTO sms_a_grade_sent (user_id, day, alert_key, sent_at) VALUES (?, ?, ?, ?)',
  ).bind(userId, day, alertKey, nowMs).run();
}

export async function sendTwilioSms(env, { to, body }) {
  const sid = env.TWILIO_ACCOUNT_SID;
  const token = env.TWILIO_AUTH_TOKEN;
  const from = env.TWILIO_FROM;
  const ms = env.TWILIO_MESSAGING_SERVICE_SID;
  const params = new URLSearchParams();
  if (ms) params.set('MessagingServiceSid', ms);
  else params.set('From', from);
  params.set('To', to);
  params.set('Body', body);
  const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${btoa(`${sid}:${token}`)}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    return { ok: false, status: res.status, errText: errText.slice(0, 200) };
  }
  return { ok: true };
}

function localDayKeyUtc(now = Date.now()) {
  const d = new Date(now);
  return d.toISOString().slice(0, 10);
}

export async function processSmsSend(db, env, userId, body, nowMs = Date.now()) {
  const val = validateSmsSendBody(body);
  if (!val.ok) return { ok: false, error: val.error, status: 400 };

  await ensureSmsAlertsSchema(db);
  const prefs = await loadSmsPrefs(db, userId);
  const twilioOk = twilioConfigured(env);
  const day = smsSendDedupeDayKey(val.alertKey) || localDayKeyUtc(nowMs);
  const dedupeKey = buildSmsDedupeRowKey(val.alertKey);
  const sentTodayCount = await countSmsSentForDay(db, userId, day);
  const alreadySent = await smsAlreadySent(db, userId, day, dedupeKey);
  const gate = evaluateSmsSendGate({ twilioOk, prefs, sentTodayCount, alreadySent });
  if (!gate.ok) return { ok: false, reason: gate.reason };
  const stratGate = evaluateSmsStrategyAllowed(prefs, val.strategyId);
  if (!stratGate.ok) return { ok: false, reason: stratGate.reason };

  const message = formatSmsAGradeMessage(val);
  const sent = await sendTwilioSms(env, { to: prefs.phone_e164, body: message });
  if (!sent.ok) return { ok: false, reason: 'twilio_error', status: sent.status || 502 };

  await recordSmsSent(db, userId, day, dedupeKey, nowMs);
  return { ok: true };
}

export function parseTwilioInboundForm(text) {
  const params = new URLSearchParams(text);
  return {
    from: params.get('From') || '',
    body: (params.get('Body') || '').trim().toUpperCase(),
  };
}

export async function handleSmsOptOut(db, fromE164) {
  const row = await db.prepare(
    'SELECT user_id FROM user_sms_alert_prefs WHERE phone_e164 = ?',
  ).bind(fromE164).first();
  if (!row) return false;
  const now = Date.now();
  await db.prepare(
    'UPDATE user_sms_alert_prefs SET enabled = 0, updated_at = ? WHERE user_id = ?',
  ).bind(now, row.user_id).run();
  return true;
}

export function jsonSms(data, status, cors) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { ...cors, 'Content-Type': 'application/json' },
  });
}

export async function handleSmsAlertsGet(env, auth, cors) {
  await ensureSmsAlertsSchema(env.DB);
  const prefs = await loadSmsPrefs(env.DB, auth.user.id);
  const status = smsProfileStatus(prefs);
  const configured = !!(prefs && prefs.phone_e164 && prefs.consent_at);
  return jsonSms({
    status,
    configured,
    enabled: !!(prefs && prefs.enabled),
    phoneLast4: prefs && prefs.phone_e164 ? phoneLast4(prefs.phone_e164) : null,
    consentAt: prefs && prefs.consent_at ? prefs.consent_at : null,
    strategies: strategiesFromPrefsColumn(prefs && prefs.strategies),
    twilioConfigured: twilioConfigured(env),
    updatedAt: prefs && prefs.updated_at ? prefs.updated_at : null,
  }, 200, cors);
}

export async function handleSmsAlertsPut(req, env, auth, cors) {
  let body = {};
  try { body = await req.json(); } catch { return jsonSms({ error: 'body must be JSON' }, 400, cors); }
  await ensureSmsAlertsSchema(env.DB);
  const now = Date.now();
  let existing = await loadSmsPrefs(env.DB, auth.user.id);
  let touched = false;

  if (Object.prototype.hasOwnProperty.call(body, 'strategies')) {
    const sv = parseStrategiesJson(body.strategies);
    if (!sv.ok) return jsonSms({ error: sv.error }, 400, cors);
    const col = serializeStrategiesColumn(sv.strategies);
    await saveSmsStrategiesOnly(env.DB, auth.user.id, col, now, existing);
    existing = await loadSmsPrefs(env.DB, auth.user.id);
    touched = true;
  }

  const hasSmsFields = body.phone !== undefined || body.consent !== undefined || body.enabled !== undefined;
  if (hasSmsFields) {
    const val = validateSmsSettingsBody(body);
    if (!val.ok) return jsonSms({ error: val.error }, 400, cors);
    const phone = val.phone || (existing && existing.phone_e164) || null;
    let consentAt = existing && existing.consent_at ? existing.consent_at : null;
    if (val.consent) consentAt = now;
    if (val.enabled && (!phone || !consentAt)) {
      return jsonSms({ error: 'Phone and consent are required to turn on text alerts' }, 400, cors);
    }
    const strategiesCol = existing && Object.prototype.hasOwnProperty.call(existing, 'strategies')
      ? existing.strategies
      : null;
    await env.DB.prepare(
      `INSERT INTO user_sms_alert_prefs (user_id, phone_e164, consent_at, enabled, strategies, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         phone_e164 = excluded.phone_e164,
         consent_at = excluded.consent_at,
         enabled = excluded.enabled,
         updated_at = excluded.updated_at`,
    ).bind(
      auth.user.id,
      phone,
      consentAt,
      val.enabled ? 1 : 0,
      strategiesCol,
      now,
    ).run();
    touched = true;
  }

  if (!touched) return jsonSms({ error: 'No settings to save' }, 400, cors);

  const prefs = await loadSmsPrefs(env.DB, auth.user.id);
  return jsonSms({
    ok: true,
    status: smsProfileStatus(prefs),
    phoneLast4: prefs && prefs.phone_e164 ? phoneLast4(prefs.phone_e164) : null,
    consentAt: prefs && prefs.consent_at ? prefs.consent_at : null,
    enabled: !!(prefs && prefs.enabled),
    strategies: strategiesFromPrefsColumn(prefs && prefs.strategies),
  }, 200, cors);
}

export async function handleSmsAlertsSend(req, env, auth, cors) {
  let body = {};
  try { body = await req.json(); } catch { return jsonSms({ error: 'body must be JSON' }, 400, cors); }
  const result = await processSmsSend(env.DB, env, auth.user.id, body);
  if (result.error) return jsonSms({ ok: false, error: result.error }, result.status || 400, cors);
  if (result.reason) return jsonSms({ ok: false, reason: result.reason }, 200, cors);
  return jsonSms({ ok: true }, 200, cors);
}

export async function handleSmsInbound(req, env, cors) {
  const text = await req.text();
  const { from, body } = parseTwilioInboundForm(text);
  const e164 = normalizeUsPhoneE164(from) || from;
  if (body === 'STOP' || body === 'STOPALL' || body === 'UNSUBSCRIBE' || body === 'CANCEL' || body === 'END' || body === 'QUIT') {
    await ensureSmsAlertsSchema(env.DB);
    await handleSmsOptOut(env.DB, e164);
  }
  return new Response(
    '<?xml version="1.0" encoding="UTF-8"?><Response></Response>',
    { status: 200, headers: { ...cors, 'Content-Type': 'text/xml' } },
  );
}