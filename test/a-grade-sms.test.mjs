import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  SMS_DAILY_CAP,
  buildSmsDedupeRowKey,
  evaluateSmsSendGate,
  formatSmsAGradeMessage,
  normalizeUsPhoneE164,
  parseTwilioInboundForm,
  smsProfileStatus,
  twilioConfigured,
  validateSmsSendBody,
  validateSmsSettingsBody,
} from '../a-grade-sms.mjs';

test('normalizeUsPhoneE164 accepts common US formats', () => {
  assert.equal(normalizeUsPhoneE164('5551234567'), '+15551234567');
  assert.equal(normalizeUsPhoneE164('1-555-123-4567'), '+15551234567');
  assert.equal(normalizeUsPhoneE164('+15551234567'), '+15551234567');
  assert.equal(normalizeUsPhoneE164('12'), null);
});

test('validateSmsSettingsBody requires consent and phone when enabling', () => {
  const bad = validateSmsSettingsBody({ enabled: true, consent: false, phone: '5551234567' });
  assert.equal(bad.ok, false);
  const good = validateSmsSettingsBody({ enabled: true, consent: true, phone: '5551234567' });
  assert.equal(good.ok, true);
  assert.equal(good.phone, '+15551234567');
  const off = validateSmsSettingsBody({ enabled: false });
  assert.equal(off.ok, true);
});

test('validateSmsSendBody requires alert fields', () => {
  assert.equal(validateSmsSendBody({}).ok, false);
  const ok = validateSmsSendBody({
    alertKey: 'NVDA|put|income|2026-12-28',
    ticker: 'nvda',
    strategyLabel: 'CSP Income',
    score: 87,
    mr: -2.1,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.ticker, 'NVDA');
});

test('evaluateSmsSendGate paths', () => {
  const prefs = { phone_e164: '+15551234567', consent_at: 1, enabled: 1 };
  assert.deepEqual(
    evaluateSmsSendGate({ twilioOk: false, prefs, sentTodayCount: 0, alreadySent: false }),
    { ok: false, reason: 'sms_not_configured' },
  );
  assert.deepEqual(
    evaluateSmsSendGate({ twilioOk: true, prefs: null, sentTodayCount: 0, alreadySent: false }),
    { ok: false, reason: 'not_configured' },
  );
  assert.deepEqual(
    evaluateSmsSendGate({ twilioOk: true, prefs: { ...prefs, enabled: 0 }, sentTodayCount: 0, alreadySent: false }),
    { ok: false, reason: 'disabled' },
  );
  assert.deepEqual(
    evaluateSmsSendGate({ twilioOk: true, prefs, sentTodayCount: 0, alreadySent: true }),
    { ok: false, reason: 'deduped' },
  );
  assert.deepEqual(
    evaluateSmsSendGate({ twilioOk: true, prefs, sentTodayCount: SMS_DAILY_CAP, alreadySent: false }),
    { ok: false, reason: 'daily_cap' },
  );
  assert.deepEqual(
    evaluateSmsSendGate({ twilioOk: true, prefs, sentTodayCount: 0, alreadySent: false }),
    { ok: true },
  );
});

test('twilioConfigured requires sid, token, and from or messaging service', () => {
  assert.equal(twilioConfigured({}), false);
  assert.equal(twilioConfigured({
    TWILIO_ACCOUNT_SID: 'a',
    TWILIO_AUTH_TOKEN: 'b',
    TWILIO_FROM: '+10000000000',
  }), true);
  assert.equal(twilioConfigured({
    TWILIO_ACCOUNT_SID: 'a',
    TWILIO_AUTH_TOKEN: 'b',
    TWILIO_MESSAGING_SERVICE_SID: 'MG123',
  }), true);
});

test('formatSmsAGradeMessage plain copy', () => {
  const msg = formatSmsAGradeMessage({
    ticker: 'NVDA',
    strategyLabel: 'CSP Income',
    score: 87,
    mr: -2.1,
  });
  assert.match(msg, /OptionsEdge Pro: NVDA hit an A on CSP Income/);
  assert.match(msg, /score 87/);
  assert.match(msg, /MR -2\.1/);
  assert.match(msg, /Reply STOP/);
});

test('smsProfileStatus labels', () => {
  assert.equal(smsProfileStatus(null), 'not_configured');
  assert.equal(smsProfileStatus({ phone_e164: '+1', consent_at: 1, enabled: 0 }), 'off');
  assert.equal(smsProfileStatus({ phone_e164: '+1', consent_at: 1, enabled: 1 }), 'on');
});

test('buildSmsDedupeRowKey keeps full client alert key', () => {
  assert.equal(buildSmsDedupeRowKey('NVDA|put|income|2026-12-28'), 'NVDA|put|income|2026-12-28');
});

test('parseTwilioInboundForm STOP body', () => {
  const p = parseTwilioInboundForm('From=%2B15551234567&Body=stop');
  assert.equal(p.from, '+15551234567');
  assert.equal(p.body, 'STOP');
});

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('HTML exposes SMS alerts UI and client send hook', () => {
  assert.match(html, /api\/alerts\/sms/);
  assert.match(html, /function saveSmsAlertsSettings\(/);
  assert.match(html, /sms-alerts-consent/);
});