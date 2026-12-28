import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('index.html and marketwatch-dev.html are byte-identical', () => {
  const idx = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(idx, html);
});

test('SMS phone field has visible text styles', () => {
  assert.match(html, /\.sms-alerts-phone\s*\{[^}]*color:\s*var\(--text\)/s);
  assert.match(html, /\.sms-alerts-phone::placeholder/);
  assert.match(html, /\.sms-alerts-phone:focus/);
  assert.doesNotMatch(html, /id="sms-alerts-phone"[^>]*background:var\(--bg\)/);
});

test('alerts panel is dialog and wires interaction helpers', () => {
  assert.match(html, /id="alerts-panel"[^>]*role="dialog"/);
  assert.match(html, /function wireAlertsPanelInteraction\(/);
  assert.match(html, /function smsPhoneInputDrafting\(/);
  assert.match(html, /isEditableField/);
});