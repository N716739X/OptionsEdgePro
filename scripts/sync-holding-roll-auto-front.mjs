/**
 * Sync holding-roll-auto.mjs (UI slice) into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'holding-roll-auto.mjs'), 'utf8');
const start = mjs.indexOf('const ROLL_STRATEGIES');
const end = mjs.indexOf('export function collectRollStrategyGroups');
if (start < 0 || end < 0) throw new Error('holding-roll-auto.mjs slice anchors missing');
let chunk = mjs.slice(start, end);

chunk = chunk
  .replace(/^const ROLL_STRATEGIES/gm, 'var HRA_ROLL_STRATEGIES')
  .replace(/\bROLL_STRATEGIES\b/g, 'HRA_ROLL_STRATEGIES')
  .replace(/^export function holdingRollGroupKey/gm, 'function hraRollGroupKey')
  .replace(/^export function buyDivConfirmedFromMrRecord/gm, 'function hraBuyDivFromMr')
  .replace(/^export function rollWindowOpenFromMr/gm, 'function hraRollWindowOpenFromMr')
  .replace(/^export function rollVerdictShouldNotify/gm, 'function hraRollVerdictNotify')
  .replace(/^export function proactiveRollDedupeKey/gm, 'function hraRollDedupeKey')
  .replace(/^export function formatProactiveRollAlertMessage/gm, 'function hraFormatRollAlertMsg')
  .replace(/^export function planProactiveRollNotification/gm, 'function hraPlanRollNotify')
  .replace(/^export function proactiveRollWindowUi/gm, 'function hraRollWindowUi')
  .replace(/\bholdingRollGroupKey\(/g, 'hraRollGroupKey(')
  .replace(/\bbuyDivConfirmedFromMrRecord\(/g, 'hraBuyDivFromMr(')
  .replace(/\brollWindowOpenFromMr\(/g, 'hraRollWindowOpenFromMr(')
  .replace(/\brollVerdictShouldNotify\(/g, 'hraRollVerdictNotify(')
  .replace(/\bproactiveRollDedupeKey\(/g, 'hraRollDedupeKey(')
  .replace(/\bformatProactiveRollAlertMessage\(/g, 'hraFormatRollAlertMsg(')
  .replace(/\bplanProactiveRollNotification\(/g, 'hraPlanRollNotify(')
  .replace(/\bproactiveRollWindowUi\(/g, 'hraRollWindowUi(')
  .replace(/\bisMrStale\(/g, 'isMrStale(')
  .replace(/^export /gm, '')
  .replace(/\bconst /g, 'var ');

const block =
  '/* HOLDING_ROLL_AUTO_SYNC_START — scripts/sync-holding-roll-auto-front.mjs */\n' +
  chunk.trim() +
  '\n/* HOLDING_ROLL_AUTO_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_ROLL_AUTO_SYNC_START[\s\S]*?\/\* HOLDING_ROLL_AUTO_SYNC_END \*\//;
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const anchor = '/* HOLDING_CARD_ACTIONS_SYNC_END */';
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_CARD_ACTIONS_SYNC_END missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced holding-roll-auto UI slice into marketwatch-dev.html');