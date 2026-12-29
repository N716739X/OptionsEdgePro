/**
 * Sync holding-health.mjs into marketwatch-dev.html (browser hh* names).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const mjs = readFileSync(join(root, 'holding-health.mjs'), 'utf8');
const quoteMjs = readFileSync(join(root, 'holding-quote.mjs'), 'utf8');
let quoteChunk = quoteMjs.replace(/^\/\*\*[\s\S]*?\*\/\s*/m, '').replace(/^function num\(v\)[\s\S]*?^}\n\n/m, '');
const quoteReplacers = [
  [/^export function formatHealthPrice/gm, 'function hhFmtPrice'],
  [/^export function formatHealthStrike/gm, 'function hhFmtStrike'],
  [/^export function resolveUnderlyingQuote/gm, 'function hhResolveQuote'],
  [/^export function isValidUnderlyingPrice/gm, 'function hhValidSpot'],
  [/^export function normalizeUnderlyingPrice/gm, 'function hhNormalizeSpot'],
  [/^export function holdingsGroupUnderlyingSymbol/gm, 'function hhGroupSymbol'],
  [/\bformatHealthPrice\(/g, 'hhFmtPrice('],
  [/\bformatHealthStrike\(/g, 'hhFmtStrike('],
  [/\bnormalizeUnderlyingPrice\(/g, 'hhNormalizeSpot('],
  [/\bisValidUnderlyingPrice\(/g, 'hhValidSpot('],
  [/\bnum\(/g, 'hmNum('],
];
for (const [re, to] of quoteReplacers) quoteChunk = quoteChunk.replace(re, () => to);

const bodyStart = mjs.indexOf('export const HEALTH_RULES');
const bodyEnd = mjs.lastIndexOf('export function scorePositionHealth');
const tailStart = mjs.indexOf('{', bodyEnd);
const tailEnd = mjs.lastIndexOf('}');
if (bodyStart < 0 || bodyEnd < 0 || tailEnd < bodyEnd) throw new Error('holding-health.mjs slice anchors missing');

let chunk = mjs.slice(bodyStart, bodyEnd) + mjs.slice(bodyEnd);

const replacers = [
  [/^import[\s\S]*?from '[^']+';?\n/gm, ''],
  [/\bformatHealthPrice\(/g, 'hhFmtPrice('],
  [/\bformatHealthStrike\(/g, 'hhFmtStrike('],
  [/\bnormalizeUnderlyingPrice\(/g, 'hhNormalizeSpot('],
  [/^function num\(v\)[\s\S]*?^}\n\n/m, ''],
  [/^export function putCushionStrikeForGroup/gm, 'function hhPutStrike'],
  [/^export function bottomSignalOpen/gm, 'function hhBottomSignalOpen'],
  [/^export function shortOptionCreditMetrics/gm, 'function hhShortCreditMetrics'],
  [/\bbottomSignalOpen\(/g, 'hhBottomSignalOpen('],
  [/\bshortOptionCreditMetrics\(/g, 'hhShortCreditMetrics('],
  [/\blauraTakeProfitFired\(/g, 'hhTakeProfitFired('],
  [/^function lauraTakeProfitFired/gm, 'function hhTakeProfitFired'],
  [/^export const HEALTH_RULES/gm, 'const HH_RULES'],
  [/^export const HEALTH_LEVEL_RANK/gm, 'const HH_LEVEL_RANK'],
  [/\bHEALTH_RULES\b/g, 'HH_RULES'],
  [/\brollWindowOpenFromMr\(/g, 'hraRollWindowOpenFromMr('],
  [/\bbuyDivConfirmedFromMrRecord\(/g, 'hraBuyDivFromMr('],
  [/\blauraRollWindowOpenForHoldings\(/g, 'hhLauraRollWindowOpen('],
  [/^export function lauraRollWindowOpenForHoldings/gm, 'function hhLauraRollWindowOpen'],
  [/^export function mrRecordFromHealthCtx/gm, 'function hhMrRecFromCtx'],
  [/^export function holdingNeedsActionNow/gm, 'function hhNeedsActionNow'],
  [/^export function resolveHoldingHealthLevel/gm, 'function hhResolveHealthLevel'],
  [/^export function holdingAtRiskRollWaitSuffix/gm, 'function hhAtRiskRollWaitSuffix'],
  [/\bresolveHoldingHealthLevel\(/g, 'hhResolveHealthLevel('],
  [/\bholdingAtRiskRollWaitSuffix\(/g, 'hhAtRiskRollWaitSuffix('],
  [/\bmrRecordFromHealthCtx\(/g, 'hhMrRecFromCtx('],
  [/\bholdingNeedsActionNow\(/g, 'hhNeedsActionNow('],
  [/^export function levelFromHealthScore/gm, 'function hhLevelFromScore'],
  [/^export function scoreHoldingHealth/gm, 'function hhScoreHealth'],
  [/^export function scorePositionHealth/gm, 'function hhScorePosition'],
  [/^export function buildLauraVerdictLine/gm, 'function hhLauraVerdict'],
  [/^export function buildSafetyNetLine/gm, 'function hhSafetyLine'],
  [/^export function buildHealthDisplayLines/gm, 'function hhHealthDisplay'],
  [/\bbuildHealthDisplayLines\(/g, 'hhHealthDisplay('],
  [/\bbuildLauraVerdictLine\(/g, 'hhLauraVerdict('],
  [/\bbuildSafetyNetLine\(/g, 'hhSafetyLine('],
  [/\bstripHealthReasonPrefix\(/g, 'hhStripReason('],
  [/^function stripHealthReasonPrefix/gm, 'function hhStripReason'],
  [/\bformatMrShort\(/g, 'hhFmtMrShort('],
  [/^function formatMrShort/gm, 'function hhFmtMrShort'],
  [/\bnum\(/g, 'hmNum('],
  [/\bcushionAboveStrike\(/g, 'hmCushionAbove('],
  [/\bdistanceBelowStrike\(/g, 'hmDistBelowCall('],
  [/\bshortPutStrikeForGroup\(/g, 'hmShortPut('],
  [/\bshortCallStrikeForGroup\(/g, 'hmShortCall('],
  [/\bsummarizeGroupPnl\(/g, 'hmSumPnl('],
  [/\bisIncomeStrategy\(/g, 'hmIncome('],
  [/\bisLeapsStrategy\(/g, 'hmLeaps('],
  [/\bdaysToExpiry\(/g, 'hmDaysToExpiry('],
  [/\bcountActiveAlertsForGroup\(/g, 'haActiveCountGroup('],
  [/\bcountActiveAlertsForPosition\(/g, 'haActiveCountPosition('],
  [/\bputCushionStrikeForGroup\(/g, 'hhPutStrike('],
  [/\blevelFromHealthScore\(/g, 'hhLevelFromScore('],
  [/\bscoreSimplePnlHealth\(/g, 'hhScoreSimplePnl('],
  [/^function scoreSimplePnlHealth/gm, 'function hhScoreSimplePnl'],
  [/^function applyPnlPenalties/gm, 'function hhApplyPnlPenalties'],
  [/\bapplyPnlPenalties\(/g, 'hhApplyPnlPenalties('],
  [/\bresolveHoldingsMr\(/g, 'hmResolveHoldingsMr('],
  [/\bbuildUngradedStockShareHealth\(/g, 'hmStockShareHealth('],
  [/\bnormalizeMrTicker\(/g, 'hmMrNormTicker('],
  [/\bbuildMrGaugeModel\(/g, 'hmMrGaugeModel('],
  [/\bgaugeFromCtx\(/g, 'hhMrGaugeFromCtx('],
  [/^function gaugeFromCtx/gm, 'function hhMrGaugeFromCtx'],
  [/^export function holdingHealthCardStatus/gm, 'function hhCardStatus'],
  [/^export function collectHoldingsHealthSummary/gm, 'function hhCollectHealthSummary'],
  [/\bholdingHealthCardStatus\(/g, 'hhCardStatus('],
  [/\bcollectHoldingsHealthSummary\(/g, 'hhCollectHealthSummary('],
];

for (const [re, to] of replacers) chunk = chunk.replace(re, () => to);
chunk = chunk.replace(/^export /gm, () => '');

const block =
  '/* HOLDING_HEALTH_SYNC_START — generated by scripts/sync-holding-health-front.mjs; edit holding-health.mjs then re-run */\n' +
  quoteChunk.trim() + '\n\n' +
  chunk.trim() +
  '\n/* HOLDING_HEALTH_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_HEALTH_SYNC_START[\s\S]*?\/\* HOLDING_HEALTH_SYNC_END \*\//;
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const anchor = '/* HOLDING_MANAGE_SYNC_END */';
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_MANAGE_SYNC_END anchor missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced holding-health front block');