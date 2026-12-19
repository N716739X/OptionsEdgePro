import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(root, 'marketwatch-dev.html'), 'utf8');

/** @param {string} startMarker @param {string} endMarker */
function syncBlockBetween(startMarker, endMarker) {
  const start = html.indexOf(`/* ${startMarker}`);
  const end = html.indexOf(`/* ${endMarker}`);
  assert.ok(start >= 0 && end > start, `${startMarker} block missing`);
  return html.slice(start, end);
}

/** @param {string} mjsPath */
function exportedBindingNames(mjsPath) {
  const src = readFileSync(join(root, mjsPath), 'utf8');
  const names = [];
  for (const m of src.matchAll(/^export (?:async )?function (\w+)/gm)) names.push(m[1]);
  for (const m of src.matchAll(/^export const (\w+)/gm)) names.push(m[1]);
  return names;
}

/** Strip comments so JSDoc cannot reference server-only names. */
function stripComments(code) {
  return code
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');
}

/** @param {string} block @param {string[]} forbidden */
function assertNoBareIdentifiers(block, forbidden, label) {
  const code = stripComments(block);
  for (const name of forbidden) {
    const re = new RegExp(`\\b${name}\\b`);
    assert.equal(
      re.test(code),
      false,
      `${label}: server export \`${name}\` must be renamed in the HTML sync block`,
    );
  }
}

test('HOLDING_ALERT_DISPLAY sync block has no un-renamed holding-alert-display exports', () => {
  const block = syncBlockBetween(
    'HOLDING_ALERT_DISPLAY_SYNC_START',
    'HOLDING_ALERT_DISPLAY_SYNC_END',
  );
  const exports = exportedBindingNames('holding-alert-display.mjs');
  const allowed = new Set(['HOLDING_ALERT_CHECK_SCHEDULE']);
  const forbidden = exports.filter((n) => !allowed.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-alert-display');
});

test('HOLDING_ALERT_DISPLAY sync block has no un-renamed holding-alerts helpers', () => {
  const block = syncBlockBetween(
    'HOLDING_ALERT_DISPLAY_SYNC_START',
    'HOLDING_ALERT_DISPLAY_SYNC_END',
  );
  assertNoBareIdentifiers(
    block,
  [
      'evaluateHoldingAlert',
      'alertSummaryLabel',
      'validateHoldingAlertInput',
      'HOLDING_ALERT_TYPES',
    ],
    'holding-alerts',
  );
});

test('HOLDING_HOLDINGS_SECTIONS sync block has no un-renamed exports', () => {
  const block = syncBlockBetween('HOLDING_HOLDINGS_SECTIONS_SYNC_START', 'HOLDING_HOLDINGS_SECTIONS_SYNC_END');
  const exports = exportedBindingNames('holding-holdings-sections.mjs');
  const allowed = new Set(['HOLDINGS_EMPTY_HINTS', 'HOLDINGS_ALWAYS_VISIBLE_KEYS', 'HOLDINGS_INCOME_STRATEGY_KEYS']);
  const forbidden = exports.filter((n) => !allowed.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-holdings-sections');
});

test('HOLDING_MR sync block has no un-renamed holding-mr exports', () => {
  const block = syncBlockBetween('HOLDING_MR_SYNC_START', 'HOLDING_MR_SYNC_END');
  const exports = exportedBindingNames('holding-mr.mjs');
  const allowed = new Set([
    'MR_GAUGE_MIN', 'MR_GAUGE_MAX', 'MR_GAUGE_STALE_MS', 'MR_GAUGE_TOOLTIP',
  ]);
  const forbidden = exports.filter((n) => !allowed.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-mr');
});

test('HOLDING_LAURA_AUTO sync block has no un-renamed holding-laura-auto exports', () => {
  const block = syncBlockBetween('HOLDING_LAURA_AUTO_SYNC_START', 'HOLDING_LAURA_AUTO_SYNC_END');
  const exports = exportedBindingNames('holding-laura-auto.mjs');
  const allowed = new Set(['LAURA_ALERTS_AUTO_KEY', 'LAURA_ALERTS_DISMISSED_KEY']);
  const forbidden = exports.filter((n) => !allowed.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-laura-auto');
  assertNoBareIdentifiers(block, ['lauraHoldingAlertPresets', 'planLauraHoldingAlerts', 'holdingAlertFingerprint'], 'holding-laura-auto imports');
});

test('HOLDING_HEALTH sync block has no un-renamed holding-health exports', () => {
  const block = syncBlockBetween('HOLDING_HEALTH_SYNC_START', 'HOLDING_HEALTH_SYNC_END');
  const exports = exportedBindingNames('holding-health.mjs');
  const allowed = new Set(['HEALTH_RULES']);
  const forbidden = exports.filter((n) => !allowed.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-health');
  assertNoBareIdentifiers(
    block,
    ['cushionAboveStrike', 'distanceBelowStrike', 'shortPutStrikeForGroup', 'shortCallStrikeForGroup',
      'summarizeGroupPnl', 'mslRollWindowOpen', 'daysToExpiry', 'countActiveAlertsForGroup', 'countActiveAlertsForPosition',
      'formatHealthPrice', 'formatHealthStrike', 'resolveUnderlyingQuote'],
    'holding-health imports',
  );
  assert.doesNotMatch(block, /\bHEALTH_RULES\b/, 'HEALTH_RULES must be HH_RULES in HTML');
});

test('HOLDING_ALERT_MODAL sync block has no un-renamed holding-alert-modal exports', () => {
  const block = syncBlockBetween('HOLDING_ALERT_MODAL_SYNC_START', 'HOLDING_ALERT_MODAL_SYNC_END');
  const exports = exportedBindingNames('holding-alert-modal.mjs');
  const renameOnSync = new Set(['plainEnglishAlertLine', 'buildHoldingAlertModalPlan']);
  const allowed = new Set(['haPlainEnglishAlertLine', 'haBuildAlertModalPlan']);
  const forbidden = exports.filter((n) => !allowed.has(n) && !renameOnSync.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-alert-modal');
  assertNoBareIdentifiers(block, ['lauraHoldingAlertPresets', 'holdingAlertFingerprint'], 'holding-alert-modal imports');
});

test('HOLDING_GROUPS sync block has no un-renamed holding-groups exports', () => {
  const block = syncBlockBetween('HOLDING_GROUPS_SYNC_START', 'HOLDING_GROUPS_SYNC_END');
  const exports = exportedBindingNames('holding-groups.mjs');
  const allowed = new Set([
    'holdingsAutoGroupKey',
    'hgLegFingerprint',
    'hgManualGroupUnevenQtyNote',
    'hgReconcileManualGroupLegIds',
    'hgApplyHoldingGroupOverrides',
    'applyHoldingGroupOverridesFront',
    'hgNormalizeOverridesPayload',
    'hgValidateManualGroupEntry',
    'hgAssertLegConservation',
    'hgCollapseLegsForDisplay',
    'hgReconcileUngroupedHoldings',
    'hgRepairManualGroupOverrides',
    'hgPlanManualGroupForSelection',
    'hgPlanManualGroupEntry',
    'hgClearManualOverridesForSymbol',
    'hgManualOverridesForSymbol',
    'hgInferStrategyFromLegRows',
    'hgPosSide',
  ]);
  const renameOnSync = new Set([
    'autoGroupKey',
    'legFingerprint',
    'manualGroupUnevenQtyNote',
    'reconcileManualGroupLegIds',
    'applyHoldingGroupOverrides',
    'normalizeOverridesPayload',
    'validateManualGroupEntry',
    'assertLegConservation',
    'collapseLegsForDisplay',
    'reconcileUngroupedHoldings',
    'repairManualGroupOverrides',
    'planManualGroupForSelection',
    'planManualGroupEntry',
    'clearManualOverridesForSymbol',
    'manualOverridesForSymbol',
    'inferStrategyFromLegRows',
  ]);
  const forbidden = exports.filter((n) => !allowed.has(n) && !renameOnSync.has(n));
  assertNoBareIdentifiers(block, forbidden, 'holding-groups');
  assertNoBareIdentifiers(block, ['groupHoldingsByStrategy', 'positionSide'], 'holding-groups imports');
  assert.doesNotMatch(block, /\bfunction num\(/, 'holding-groups: num() must be hmNum in HTML');
});

test('HOLDING_LEG_DISPLAY sync block has no un-renamed exports', () => {
  const block = syncBlockBetween('HOLDING_LEG_DISPLAY_SYNC_START', 'HOLDING_LEG_DISPLAY_SYNC_END');
  const exports = exportedBindingNames('holding-leg-display.mjs');
  assertNoBareIdentifiers(block, exports, 'holding-leg-display');
  assert.doesNotMatch(block, /\bfunction num\(/, 'holding-leg-display: num() must be hmNum in HTML');
});

test('HOLDING_ROLL_AUTO sync block has no un-renamed server-only symbols', () => {
  const block = syncBlockBetween('HOLDING_ROLL_AUTO_SYNC_START', 'HOLDING_ROLL_AUTO_SYNC_END');
  assertNoBareIdentifiers(
    block,
    [
      'applyHoldingGroupOverrides',
      'computeMslRollVerdict',
      'collectRollStrategyGroups',
      'fireProactiveRollEventsForUser',
      'holdingRollGroupKey',
    ],
    'holding-roll-auto',
  );
});

test('HOLDING_CARD_ACTIONS sync block has no un-renamed exports', () => {
  const block = syncBlockBetween('HOLDING_CARD_ACTIONS_SYNC_START', 'HOLDING_CARD_ACTIONS_SYNC_END');
  const exports = exportedBindingNames('holding-card-actions.mjs');
  assertNoBareIdentifiers(block, exports, 'holding-card-actions');
});

test('HOLDING_MANAGE sync block has no un-renamed symbols from holding-manage front slice', () => {
  const block = syncBlockBetween('HOLDING_MANAGE_SYNC_START', 'HOLDING_MANAGE_SYNC_END');
  assertNoBareIdentifiers(
    block,
    [
      'rollTimingNote',
      'mslRollWindowOpen',
      'mslMaxRiskZoneText',
      'holdingAlertFingerprint',
      'planLauraHoldingAlerts',
      'lauraHoldingAlertPresets',
      'whatToDoNowForGroup',
      'holdingManageAlertPresets',
      'cushionAboveStrike',
      'distanceBelowStrike',
      'findLegPositionId',
      'isIncomeStrategy',
      'isLeapsStrategy',
      'daysToExpiry',
      'strikeMoney',
      'shortPutStrikeForGroup',
      'shortCallStrikeForGroup',
      'shortPutLegId',
      'shortCallLegId',
      'anyOptionLegId',
    ],
    'holding-manage',
  );
  assert.doesNotMatch(block, /\bfunction num\(/, 'holding-manage: internal num() must be hmNum in HTML');
});

const BROWSER_GLOBALS_COMMENT = `/* globals alert, confirm, prompt, Notification, clearInterval, clearTimeout, setInterval, setTimeout, fetch, URL, URLSearchParams, FormData, Blob, File, FileReader, AbortController, TextDecoder, TextEncoder, performance, localStorage, sessionStorage, console, navigator, location, history, document, window, MutationObserver, IntersectionObserver, ResizeObserver, requestAnimationFrame, cancelAnimationFrame, CustomEvent, Event, HTMLElement, Element, Node, SVGElement, structuredClone, crypto, atob, btoa, Chart */\n`;

test('inline scripts pass eslint no-undef (browser + page scope)', () => {
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  const dir = mkdtempSync(join(tmpdir(), 'oep-inline-eslint-'));
  try {
    const scripts = [];
    let m;
    while ((m = re.exec(html)) !== null) {
      const attrs = m[1] || '';
      if (/\bsrc\s*=/i.test(attrs)) continue;
      const code = m[2].trim();
      if (code) scripts.push(code);
    }
    assert.ok(scripts.length > 0, 'expected inline scripts in marketwatch-dev.html');
    scripts.forEach((code, i) => {
      writeFileSync(join(dir, `inline-script-${i + 1}.js`), BROWSER_GLOBALS_COMMENT + code);
    });
    writeFileSync(
      join(dir, 'eslint.config.mjs'),
      `export default [{
  files: ['inline-script-*.js'],
  languageOptions: { ecmaVersion: 2022, sourceType: 'script' },
  rules: { 'no-undef': 'error', 'no-unused-vars': 'off' }
}];`,
    );
    let out = '';
    try {
      out = execFileSync('npx', ['--yes', 'eslint@9.17.0', '.'], {
        encoding: 'utf8',
        cwd: dir,
      });
    } catch (e) {
      const msg = [e.stdout, e.stderr].filter(Boolean).join('\n');
      assert.fail(`eslint no-undef failed for inline scripts:\n${msg}`);
    }
    assert.equal(out.trim(), '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});