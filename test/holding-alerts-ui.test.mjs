import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const alertMjs = [
  'holding-alerts.mjs',
  'holding-alert-display.mjs',
  'holding-alert-modal.mjs',
  'holding-laura-auto.mjs',
  'holding-manage.mjs',
].map((f) => join(root, f));

test('holding alert modules do not use native prompt/confirm/alert', () => {
  for (const path of alertMjs) {
    const src = readFileSync(path, 'utf8');
    assert.doesNotMatch(src, /\bprompt\s*\(/, `${path} must not call prompt()`);
    assert.doesNotMatch(src, /\bconfirm\s*\(/, `${path} must not call confirm()`);
    assert.doesNotMatch(src, /\balert\s*\(/, `${path} must not call alert()`);
  }
});

test('holdings alert UI block in marketwatch-dev.html avoids native prompt/confirm/alert', () => {
  const html = readFileSync(join(root, 'marketwatch-dev.html'), 'utf8');
  const start = html.indexOf('function openHoldingAlertModal(');
  const end = html.indexOf('async function loadHoldingAlerts', start);
  assert.ok(start >= 0 && end > start, 'holdings alert UI block not found');
  const block = html.slice(start, end);
  assert.doesNotMatch(block, /\bprompt\s*\(/, 'Add alert flow must not use prompt()');
  assert.doesNotMatch(block, /\bconfirm\s*\(/, 'Add alert flow must not use confirm()');
  assert.doesNotMatch(block, /\balert\s*\(/, 'Add alert flow must not use alert()');
});