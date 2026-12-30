/**
 * Sync grade-sort-mr.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'grade-sort-mr.mjs'), 'utf8');
mjs = mjs.replace(/^import[\s\S]*?from '[^']+';?\n\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');

const replacers = [
  [/^export function finiteMr/gm, 'function gradeSortFiniteMr'],
  [/^export function mrTieFreshnessTier/gm, 'function mrTieFreshnessTier'],
  [/^export function compareMrForGradeTieBreak/gm, 'function compareMrForGradeTieBreak'],
  [/\bfiniteMr\(/g, 'gradeSortFiniteMr('],
  [/\bisMrStale\(/g, 'isMrStaleFront('],
];

for (const [re, to] of replacers) mjs = mjs.replace(re, () => to);

const block =
  '/* GRADE_SORT_MR_SYNC_START — scripts/sync-grade-sort-mr-front.mjs */\n' +
  mjs.trim() +
  '\n/* GRADE_SORT_MR_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* GRADE_SORT_MR_SYNC_START[\s\S]*?\/\* GRADE_SORT_MR_SYNC_END \*\//;
const anchor = '/* MR_A_GRADE_GATE_SYNC_END */';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('MR_A_GRADE_GATE_SYNC_END anchor missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced grade-sort-mr into marketwatch-dev.html');