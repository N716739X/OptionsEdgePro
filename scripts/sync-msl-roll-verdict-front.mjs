/**
 * Sync msl-roll-verdict.mjs into marketwatch-dev.html (before roll holdings sync).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'msl-roll-verdict.mjs'), 'utf8');
mjs = mjs.replace(/^import[\s\S]*?from '[^']+';?\n\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/^function candidatePassesLauraPricing/gm, 'function mrvCandidatePassesPricing')
  .replace(/^export function formatRollLegPlain/gm, 'function mrvFormatRollLegPlain')
  .replace(/^export function planRollChecklistState/gm, 'function mrvPlanRollChecklistState')
  .replace(/^export function computeMslRollVerdict/gm, 'function mrvComputeMslRollVerdict')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/\bformatRollLegPlain\(/g, 'mrvFormatRollLegPlain(')
  .replace(/\bconst /g, 'var ')
  .replace(/\blet /g, 'var ')
  .replace(/\bcandidatePassesLauraPricing\(/g, 'mrvCandidatePassesPricing(')
  .replace(/\bisRollPricingPass\(/g, 'mrpIsRollPricingPass(');

const block =
  '/* MSL_ROLL_VERDICT_SYNC_START — scripts/sync-msl-roll-verdict-front.mjs */\n' +
  mjs.trim() +
  '\n/* MSL_ROLL_VERDICT_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* MSL_ROLL_VERDICT_SYNC_START[\s\S]*?\/\* MSL_ROLL_VERDICT_SYNC_END \*\//;
const anchor = '/* MSL_ROLL_HOLDINGS_SYNC_START';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('MSL_ROLL_HOLDINGS_SYNC anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced msl-roll-verdict into marketwatch-dev.html');