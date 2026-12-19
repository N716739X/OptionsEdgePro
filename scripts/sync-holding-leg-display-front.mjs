/**
 * Sync holding-leg-display.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'holding-leg-display.mjs'), 'utf8');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/^export function fmtMoneyStrike/gm, 'function hldFmtMoneyStrike')
  .replace(/^export function holdingLegRoleLabel/gm, 'function hldLegRoleLabel')
  .replace(/^export function legExpiryExtra/gm, 'function hldLegExpiryExtra')
  .replace(/^export function strikeLadderPadding/gm, 'function hldLadderPadding')
  .replace(/^export function strikeLadderPct/gm, 'function hldLadderPct')
  .replace(/^export function estimateLadderBreakeven/gm, 'function hldEstimateLadderBreakeven')
  .replace(/^export function groupExpirationPnlPerShare/gm, 'function hldGroupExpPnlPerShare')
  .replace(/^export function findExpirationBreakevenRoots/gm, 'function hldFindExpBeRoots')
  .replace(/^export function pickDisplayExpirationBreakeven/gm, 'function hldPickExpBe')
  .replace(/\bgroupExpirationPnlPerShare\(/g, 'hldGroupExpPnlPerShare(')
  .replace(/\bfindExpirationBreakevenRoots\(/g, 'hldFindExpBeRoots(')
  .replace(/\bpickDisplayExpirationBreakeven\(/g, 'hldPickExpBe(')
  .replace(/\bestimateLadderBreakeven\(/g, 'hldEstimateLadderBreakeven(')
  .replace(/^export function collectStrikeLadderPoints/gm, 'function hldCollectLadderPoints')
  .replace(/^export function sortGroupLegsForDisplay/gm, 'function hldSortGroupLegs')
  .replace(/^export function ladderBreakevenLineLabel/gm, 'function hldLadderBeLineLabel')
  .replace(/^export function ladderMarkerTooltip/gm, 'function hldLadderMarkerTooltip')
  .replace(/^export function ladderLegendForMarkers/gm, 'function hldLadderLegend')
  .replace(/^export function resolveLadderLabelOverlaps/gm, 'function hldResolveLadderOverlaps')
  .replace(/^export function buildStrikeLadderLayout/gm, 'function hldBuildLadderLayout')
  .replace(/^export function signedOptionNetPerShare/gm, 'function hldSignedOptNetPerShare')
  .replace(/^export function formatGroupNetBasisLine/gm, 'function hldFormatGroupNetBasisLine')
  .replace(/^export function ladderLabelAlignClass/gm, 'function hldLadderLabelAlignClass')
  .replace(/\bsignedOptionNetPerShare\(/g, 'hldSignedOptNetPerShare(')
  .replace(/\blongCallStrikeFromGroup\(/g, 'hldLongCallStrike(')
  .replace(/\bvalidSpot\(/g, 'hldValidSpot(')
  .replace(/\bladderBreakevenLineLabel\(/g, 'hldLadderBeLineLabel(')
  .replace(/\bladderMarkerTooltip\(/g, 'hldLadderMarkerTooltip(')
  .replace(/\bladderLegendForMarkers\(/g, 'hldLadderLegend(')
  .replace(/\bladderLabelAlignClass\(/g, 'hldLadderLabelAlignClass(')
  .replace(/\bresolveLadderLabelOverlaps\(/g, 'hldResolveLadderOverlaps(')
  .replace(/\bcollectStrikeLadderPoints\(/g, 'hldCollectLadderPoints(')
  .replace(/\bestimateLadderBreakeven\(/g, 'hldEstimateLadderBreakeven(')
  .replace(/\bstrikeLadderPct\(/g, 'hldLadderPct(')
  .replace(/\bfmtMoneyStrike\(/g, 'hldFmtMoneyStrike(')
  .replace(/\bshortPremiumPerShare\(/g, 'hldShortPremiumPerShare(')
  .replace(/\bstockBasisPerShare\(/g, 'hldStockBasisPerShare(')
  .replace(/\bcspCreditPerShare\(/g, 'hldCspCreditPerShare(')
  .replace(/\bgroupOptionContractQty\(/g, 'hldGroupOptQty(')
  .replace(/\bfunction longCallStrikeFromGroup/gm, 'function hldLongCallStrike')
  .replace(/^function num\(v\) \{[\s\S]*?\}\n\n/m, '')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/\bfmtMoneyStrike\(/g, 'hldFmtMoneyStrike(')
  .replace(/\bholdingLegRoleLabel\(/g, 'hldLegRoleLabel(')
  .replace(/\bunitsOf\(/g, 'hldUnitsOf(')
  .replace(/\bstrikeLadderPadding\(/g, 'hldLadderPadding(')
  .replace(/\bconst /g, 'var ')
  .replace(/\blet /g, 'var ');

mjs = mjs.replace(/^export /gm, '');
mjs = mjs.replace(/\bfunction unitsOf\(/g, 'function hldUnitsOf(');

const block =
  '/* HOLDING_LEG_DISPLAY_SYNC_START — scripts/sync-holding-leg-display-front.mjs */\n' +
  mjs.trim() +
  '\n/* HOLDING_LEG_DISPLAY_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_LEG_DISPLAY_SYNC_START[\s\S]*?\/\* HOLDING_LEG_DISPLAY_SYNC_END \*\//;
const anchor = '/* HOLDING_MANAGE_SYNC_START';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_MANAGE_SYNC anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced holding-leg-display into marketwatch-dev.html');