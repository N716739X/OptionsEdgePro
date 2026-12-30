/**
 * Sync mr-a-grade-gate.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'mr-a-grade-gate.mjs'), 'utf8');
mjs = mjs.replace(/^import[\s\S]*?from '[^']+';?\n\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs.replace(/^export \{ MR_BUY_A_ROW_LABEL \};?\n\n/m, '');
mjs = mjs.replace(/^export const MR_BUY_A_ROW_LABEL[\s\S]*?;\n\n/m, '');

const replacers = [
  [/^export const MR_BUY_A_HEADLINE_NEED/gm, 'const MR_BUY_A_HEADLINE_NEED'],
  [/^export function finiteMr/gm, 'function mrGateFiniteMr'],
  [/^export function mrPassesBuyAGradeGate/gm, 'function mrPassesBuyAGradeGate'],
  [/^export function mrBuyAGradeCriterion/gm, 'function mrBuyAGradeCriterion'],
  [/\bfiniteMr\(/g, 'mrGateFiniteMr('],
];

for (const [re, to] of replacers) mjs = mjs.replace(re, () => to);

const block =
  '/* MR_A_GRADE_GATE_SYNC_START — scripts/sync-mr-a-grade-gate-front.mjs */\n' +
  mjs.trim() +
  '\n/* MR_A_GRADE_GATE_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* MR_A_GRADE_GATE_SYNC_START[\s\S]*?\/\* MR_A_GRADE_GATE_SYNC_END \*\//;
const anchor = '/* MR_TILE_DEPTH_SYNC_END */';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('MR_TILE_DEPTH_SYNC_END anchor missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced mr-a-grade-gate into marketwatch-dev.html');