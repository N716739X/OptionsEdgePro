/**
 * Sync sl-vs-msl-verdict.mjs into marketwatch-dev.html (SL vs MSL tab).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

function prepForBrowser(src, { renameVerdict = false } = {}) {
  let mjs = src;
  mjs = mjs.replace(/^import[\s\S]*?from\s+['"].+['"];\s*\n/gm, '');
  mjs = mjs.replace(/^export \{[\s\S]*?\};\s*\n/gm, '');
  mjs = mjs.replace(/^export const /gm, 'var ');
  mjs = mjs.replace(/^export function /gm, 'function ');
  mjs = mjs.replace(/^export /gm, '');
  mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
  if (renameVerdict) {
    mjs = mjs
      .replace(/^function computeSlVsMslVerdict/gm, 'function svsComputeVerdict')
      .replace(/\bnum\(/g, 'hmNum(');
  }
  return mjs.trim();
}

const laura = prepForBrowser(readFileSync(join(root, 'sl-vs-msl-laura.mjs'), 'utf8'));
const verdict = prepForBrowser(readFileSync(join(root, 'sl-vs-msl-verdict.mjs'), 'utf8'), {
  renameVerdict: true,
});
let mjs = `${laura}\n\n${verdict}`;

const block =
  '/* SL_VS_MSL_VERDICT_SYNC_START — scripts/sync-sl-vs-msl-verdict-front.mjs */\n' +
  mjs.trim() +
  '\n/* SL_VS_MSL_VERDICT_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* SL_VS_MSL_VERDICT_SYNC_START[\s\S]*?\/\* SL_VS_MSL_VERDICT_SYNC_END \*\//;
const anchor = '// SL vs MSL COMPARISON';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('SL vs MSL COMPARISON anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced sl-vs-msl-verdict into marketwatch-dev.html');