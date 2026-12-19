/**
 * Sync holding-groups.mjs into marketwatch-dev.html (manual overrides + leg conservation).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'holding-groups.mjs'), 'utf8');

mjs = mjs.replace(/^import .+holding-strategies.+\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');

const renameMap = [
  ['export function autoGroupKey', 'function holdingsAutoGroupKey'],
  ['export function legFingerprint', 'function hgLegFingerprint'],
  ['export function manualGroupUnevenQtyNote', 'function hgManualGroupUnevenQtyNote'],
  ['export function reconcileManualGroupLegIds', 'function hgReconcileManualGroupLegIds'],
  ['export function applyHoldingGroupOverrides', 'function hgApplyHoldingGroupOverrides'],
  ['export function normalizeOverridesPayload', 'function hgNormalizeOverridesPayload'],
  ['export function validateManualGroupEntry', 'function hgValidateManualGroupEntry'],
  ['export function assertLegConservation', 'function hgAssertLegConservation'],
  ['export function collapseLegsForDisplay', 'function hgCollapseLegsForDisplay'],
  ['export function reconcileUngroupedHoldings', 'function hgReconcileUngroupedHoldings'],
  ['export function repairManualGroupOverrides', 'function hgRepairManualGroupOverrides'],
  ['export function planManualGroupForSelection', 'function hgPlanManualGroupForSelection'],
  ['export function planManualGroupEntry', 'function hgPlanManualGroupEntry'],
  ['export function clearManualOverridesForSymbol', 'function hgClearManualOverridesForSymbol'],
  ['export function manualOverridesForSymbol', 'function hgManualOverridesForSymbol'],
  ['export function inferStrategyFromLegRows', 'function hgInferStrategyFromLegRows'],
];
for (const [from, to] of renameMap) {
  mjs = mjs.replace(from, to);
}

const globalRenames = [
  ['legFingerprint', 'hgLegFingerprint'],
  ['autoGroupKey', 'holdingsAutoGroupKey'],
  ['reconcileManualGroupLegIds', 'hgReconcileManualGroupLegIds'],
  ['reconcileUngroupedHoldings', 'hgReconcileUngroupedHoldings'],
  ['normalizeOverridesPayload', 'hgNormalizeOverridesPayload'],
  ['collapseLegsForDisplay', 'hgCollapseLegsForDisplay'],
  ['assertLegConservation', 'hgAssertLegConservation'],
  ['validateManualGroupEntry', 'hgValidateManualGroupEntry'],
  ['repairManualGroupOverrides', 'hgRepairManualGroupOverrides'],
  ['planManualGroupForSelection', 'hgPlanManualGroupForSelection'],
  ['planManualGroupEntry', 'hgPlanManualGroupEntry'],
  ['clearManualOverridesForSymbol', 'hgClearManualOverridesForSymbol'],
  ['manualOverridesForSymbol', 'hgManualOverridesForSymbol'],
  ['inferStrategyFromLegRows', 'hgInferStrategyFromLegRows'],
];
for (const [from, to] of globalRenames) {
  mjs = mjs.replace(new RegExp(`\\b${from}\\b`, 'g'), to);
}

mjs = mjs
  .replace(/\bgroupHoldingsByStrategy\b/g, 'groupHoldingsByStrategyFront')
  .replace(/\bpositionSide\b/g, 'hgPosSide')
  .replace(/\bfunction num\(v\)[\s\S]*?}\n\n/m, '')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/\bconst STRATEGIES\b/g, 'var HG_STRATEGIES')
  .replace(/(?<!HG_)STRATEGIES\b/g, 'HG_STRATEGIES')
  .replace(/^const /gm, 'var ')
  .replace(/^let /gm, 'var ');

const prelude =
  'function hgPosSide(units) {\n' +
  '  if (units == null || units === 0) return null;\n' +
  '  return units > 0 ? \'long\' : \'short\';\n' +
  '}\n';

const wrapper =
  'function applyHoldingGroupOverridesFront(holdings, overrides) {\n' +
  '  return hgApplyHoldingGroupOverrides(holdings, overrides || {});\n' +
  '}\n';

const block =
  '/* HOLDING_GROUPS_SYNC_START — scripts/sync-holding-groups-front.mjs */\n' +
  prelude +
  mjs.trim() + '\n' +
  wrapper +
  '/* HOLDING_GROUPS_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_GROUPS_SYNC_START[\s\S]*?\/\* HOLDING_GROUPS_SYNC_END \*\//;
const anchorStart = 'var HOLDING_GROUPS_LS_KEY = \'oep_holding_group_overrides\';';

if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const holdingsKeyIdx = html.indexOf(anchorStart);
  if (holdingsKeyIdx < 0) throw new Error('HOLDING_GROUPS_LS_KEY anchor missing');
  const fnIdx = html.indexOf('function holdingsAutoGroupKey(group)', holdingsKeyIdx);
  const loadIdx = html.indexOf('function loadHoldingGroupOverridesFromStorage()', fnIdx);
  if (fnIdx < 0 || loadIdx < 0) throw new Error('holding-groups front block anchors missing');
  html = html.slice(0, fnIdx) + block + '\n' + html.slice(loadIdx);
}

writeFileSync(htmlPath, html);
console.log('Synced holding-groups into marketwatch-dev.html');