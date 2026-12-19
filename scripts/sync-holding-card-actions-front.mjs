/**
 * Sync holding-card-actions.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'holding-card-actions.mjs'), 'utf8');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/^export const HOLDINGS_GROUP_MANAGE_STRATEGIES/gm, 'const HCA_MANAGE_STRATEGIES')
  .replace(/^export function holdingsGroupCanManage/gm, 'function hcaGroupCanManage')
  .replace(/^export function holdingsGroupCanPlanRoll/gm, 'function hcaGroupCanPlanRoll')
  .replace(/^export function holdingsGroupMoreMenuItemKeys/gm, 'function hcaGroupMoreMenuKeys')
  .replace(/^export function buildHoldingsGroupCardActionsHtml/gm, 'function hcaBuildGroupCardActionsHtml')
  .replace(/\bholdingsGroupCanManage\(/g, 'hcaGroupCanManage(')
  .replace(/\bholdingsGroupCanPlanRoll\(/g, 'hcaGroupCanPlanRoll(')
  .replace(/\bholdingsGroupMoreMenuItemKeys\(/g, 'hcaGroupMoreMenuKeys(')
  .replace(/\bbuildHoldingsGroupCardActionsHtml\(/g, 'hcaBuildGroupCardActionsHtml(')
  .replace(/\bHOLDINGS_GROUP_MANAGE_STRATEGIES\b/g, 'HCA_MANAGE_STRATEGIES')
  .replace(/^export /gm, '')
  .replace(/\bconst /g, 'var ');

const block =
  '/* HOLDING_CARD_ACTIONS_SYNC_START — scripts/sync-holding-card-actions-front.mjs */\n' +
  mjs.trim() +
  '\n/* HOLDING_CARD_ACTIONS_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_CARD_ACTIONS_SYNC_START[\s\S]*?\/\* HOLDING_CARD_ACTIONS_SYNC_END \*\//;
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const anchor = '/* HOLDING_HOLDINGS_SECTIONS_SYNC_END */';
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_HOLDINGS_SECTIONS_SYNC_END missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced holding-card-actions into marketwatch-dev.html');