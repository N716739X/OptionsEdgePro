/**
 * Sync holding-alert-modal.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'holding-alert-modal.mjs'), 'utf8');
mjs = mjs.replace(/^import .+\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/^export function plainEnglishAlertLine/gm, 'function haPlainEnglishAlertLine')
  .replace(/^export function buildHoldingAlertModalPlan/gm, 'function haBuildAlertModalPlan')
  .replace(/\bholdingAlertFingerprint\b/g, 'hmAlertFingerprint')
  .replace(/\blauraHoldingAlertPresets\b/g, 'hmLauraAlertPresets')
  .replace(/\bplainEnglishAlertLine\b/g, 'haPlainEnglishAlertLine')
  .replace(/\bfunction num\(v\)[\s\S]*?}\n\n/m, '')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/^const /gm, 'var ')
  .replace(/^let /gm, 'var ');

const block =
  '/* HOLDING_ALERT_MODAL_SYNC_START — scripts/sync-holding-alert-modal-front.mjs */\n' +
  mjs.trim() +
  '\n/* HOLDING_ALERT_MODAL_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_ALERT_MODAL_SYNC_START[\s\S]*?\/\* HOLDING_ALERT_MODAL_SYNC_END \*\//;
const anchor = '/* HOLDING_ALERT_DISPLAY_SYNC_START';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_ALERT_DISPLAY_SYNC anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced holding-alert-modal into marketwatch-dev.html');