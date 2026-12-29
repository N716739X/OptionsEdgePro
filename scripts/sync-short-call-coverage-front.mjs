/**
 * Sync short-call-coverage.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'short-call-coverage.mjs'), 'utf8');
mjs = mjs.replace(/^import[\s\S]*?from '[^']+';?\n\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/\bgroupHoldingsByStrategy\(/g, 'groupHoldingsByStrategyFront(');
mjs = mjs.replace(/^export function /gm, 'function ');
mjs = mjs.replace(/^export function/gm, 'function');

const block =
  '/* SHORT_CALL_COVERAGE_SYNC_START — scripts/sync-short-call-coverage-front.mjs */\n' +
  mjs.trim() +
  '\n/* SHORT_CALL_COVERAGE_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* SHORT_CALL_COVERAGE_SYNC_START[\s\S]*?\/\* SHORT_CALL_COVERAGE_SYNC_END \*\//;
const anchor = 'function groupHoldingsByStrategyFront(holdings) {';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('groupHoldingsByStrategyFront anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced short-call-coverage into marketwatch-dev.html');