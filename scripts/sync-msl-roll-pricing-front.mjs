/**
 * Sync msl-roll-pricing.mjs into marketwatch-dev.html (Plan a roll scan).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'msl-roll-pricing.mjs'), 'utf8');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');

const fnRenames = [
  ['classifyPutCreditPct', 'mrpClassifyPutCreditPct'],
  ['classifyCallDebitPct', 'mrpClassifyCallDebitPct'],
  ['rollLegPricingTier', 'mrpRollLegPricingTier'],
  ['isRollPricingPass', 'mrpIsRollPricingPass'],
  ['annotateRollCandidatePricing', 'mrpAnnotateRollCandidatePricing'],
  ['ccUpDayFromChange', 'mrpUpDayFromChange'],
  ['priceNearResistance', 'mrpPriceNearResistance'],
  ['mslRollDownTimingOpen', 'mrpRollDownTimingOpen'],
  ['mslPutRollUpTimingOpen', 'mrpPutRollUpTimingOpen'],
  ['mslAdjustRuleThresholds', 'mrpAdjustRuleThresholds'],
  ['pickMslRollStar', 'mslPickRollStar'],
  ['isLeapsDte', 'mrpIsLeapsDte'],
];

for (const [from, to] of fnRenames) {
  mjs = mjs.replace(new RegExp(`^export function ${from}\\b`, 'gm'), `function ${to}`);
}
for (const [from, to] of fnRenames) {
  if (from === to) continue;
  mjs = mjs.replace(new RegExp(`\\b${from}\\b`, 'g'), to);
}
mjs = mjs
  .replace(/^export const PLAN_ROLL_CHECKLIST_LABELS/gm, 'var MRP_CHECKLIST_LABELS')
  .replace(/^export const /gm, 'var ')
  .replace(/^function num\(v\)[\s\S]*?^}\n\n/gm, '')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/^\/\*\* @typedef[\s\S]*?\*\/\n/gm, '')
  .replace(/\bconst /g, 'var ')
  .replace(/\blet /g, 'var ');

const block =
  '/* MSL_ROLL_PRICING_SYNC_START — scripts/sync-msl-roll-pricing-front.mjs */\n' +
  mjs.trim() +
  '\n/* MSL_ROLL_PRICING_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* MSL_ROLL_PRICING_SYNC_START[\s\S]*?\/\* MSL_ROLL_PRICING_SYNC_END \*\//;
const anchor = 'function mslAdjConfluence(price, sma200, support) {';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('mslAdjConfluence anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced msl-roll-pricing into marketwatch-dev.html');