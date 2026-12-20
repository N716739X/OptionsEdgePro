/**
 * Sync analyzer-mr.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'analyzer-mr.mjs'), 'utf8');
mjs = mjs.replace(/^import[\s\S]*?from '[^']+';?\n\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs.replace(/^export \{[\s\S]*?\};?\n?/m, '');
mjs = mjs
  .replace(/^export function buildAnalyzerMrCardPatch/gm, 'function buildAnalyzerMrCardPatch')
  .replace(/\bresolveHoldingsMr\(/g, 'hmResolveHoldingsMr(')
  .replace(/\bnormalizeMrTicker\(/g, 'hmMrNormTicker(');

const block =
  '/* ANALYZER_MR_SYNC_START — scripts/sync-analyzer-mr-front.mjs */\n' +
  mjs.trim() +
  '\n/* ANALYZER_MR_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* ANALYZER_MR_SYNC_START[\s\S]*?\/\* ANALYZER_MR_SYNC_END \*\//;
const anchor = '/* HOLDING_MR_SYNC_END */';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_MR_SYNC_END anchor missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced analyzer-mr into marketwatch-dev.html');