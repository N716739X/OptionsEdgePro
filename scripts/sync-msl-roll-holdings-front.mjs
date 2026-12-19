/**
 * Sync msl-roll-holdings.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'msl-roll-holdings.mjs'), 'utf8');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/^export function signedLegUnits/gm, 'function mrhSignedLegUnits')
  .replace(/^export function rollPrefillFromHoldingGroup/gm, 'function mrhRollPrefillFromHoldingGroup')
  .replace(/^export function mslRollMergeExpirations/gm, 'function mrhMslRollMergeExpirations')
  .replace(/^export function formatMslRollWindowPlain/gm, 'function mrhFormatMslRollWindowPlain')
  .replace(/\bfunction num\(v\)[\s\S]*?}\n\n/m, '')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/\bsignedLegUnits\(/g, 'mrhSignedLegUnits(')
  .replace(/^const /gm, 'var ')
  .replace(/^let /gm, 'var ')
  .replace(/\bconst /g, 'var ');

const block =
  '/* MSL_ROLL_HOLDINGS_SYNC_START — scripts/sync-msl-roll-holdings-front.mjs */\n' +
  mjs.trim() +
  '\n/* MSL_ROLL_HOLDINGS_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* MSL_ROLL_HOLDINGS_SYNC_START[\s\S]*?\/\* MSL_ROLL_HOLDINGS_SYNC_END \*\//;
const anchor = '// MY MSL POSITIONS — synced to account when logged in';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('MSL roll holdings anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced msl-roll-holdings into marketwatch-dev.html');