import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  buildHoldingsGroupCardActionsHtml,
  holdingsGroupCanManage,
  holdingsGroupCanPlanRoll,
  holdingsGroupMoreMenuItemKeys,
} from '../holding-card-actions.mjs';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('holdingsGroupCanManage and plan roll gating', () => {
  assert.equal(holdingsGroupCanManage('MSL'), true);
  assert.equal(holdingsGroupCanManage('CSP'), true);
  assert.equal(holdingsGroupCanPlanRoll('MSL'), true);
  assert.equal(holdingsGroupCanPlanRoll('SL'), true);
  assert.equal(holdingsGroupCanPlanRoll('CSP'), false);
});

test('holdingsGroupMoreMenuItemKeys adds reset only for manual groups', () => {
  assert.deepEqual(holdingsGroupMoreMenuItemKeys({ manual: false }), ['alert_underlying', 'ungroup']);
  assert.deepEqual(holdingsGroupMoreMenuItemKeys({ manual: true }), [
    'alert_underlying',
    'ungroup',
    'reset_auto',
  ]);
});

test('buildHoldingsGroupCardActionsHtml order: plan roll, manage, more', () => {
  const html = buildHoldingsGroupCardActionsHtml({
    planRollOnclick: 'roll()',
    manageOnclick: 'manage()',
    menuEntries: [{ key: 'ungroup', onclick: 'ung(); closeHoldingsMoreMenus()' }],
  });
  const iRoll = html.indexOf('Plan a roll');
  const iManage = html.indexOf('>Manage<');
  const iMore = html.indexOf('More');
  assert.ok(iRoll >= 0 && iManage > iRoll && iMore > iManage);
  assert.match(html, /holdings-more-btn/);
  assert.doesNotMatch(html, /holdings-more-placeholder/);
});

test('buildHoldingsGroupCardActionsHtml keeps more placeholder for alignment without menu', () => {
  const html = buildHoldingsGroupCardActionsHtml({
    manageOnclick: 'manage()',
    menuEntries: [],
  });
  assert.match(html, /holdings-more-placeholder/);
  assert.doesNotMatch(html, /holdings-more-btn/);
});

test('marketwatch-dev grouped card uses More menu not inline secondary buttons', () => {
  const fn = dev.slice(dev.indexOf('function renderHoldingsGroupCard'));
  const body = fn.slice(0, fn.indexOf('function renderHoldingsUngroupedRows'));
  assert.match(body, /hcaBuildGroupCardActionsHtml/);
  assert.doesNotMatch(body, />Reset to auto<\/button>/);
  assert.doesNotMatch(body, />Ungroup<\/button>/);
  assert.doesNotMatch(body, />Add alert \(underlying\)<\/button>/);
  assert.match(body, /hcaBuildGroupCardActionsHtml/);
});

test('holdings group card header scan styles and health label', () => {
  assert.match(dev, /\.holdings-symbol-ticker[\s\S]*font-size:\s*23px/);
  assert.match(dev, /holdings-health-score">Health '\s*\+\s*Math\.round\(health\.score\)\s*\+\s*'\/100/);
});

test('holdings card actions render inside group head before health row', () => {
  const fn = dev.slice(dev.indexOf('function renderHoldingsGroupCard'));
  const body = fn.slice(0, fn.indexOf('function renderHoldingsUngroupedRows'));
  assert.match(body, /actionsHtml \+\s*'\s*<\/div>'\s*\+\s*renderHoldingsHealthBarHtml/);
  assert.doesNotMatch(body, /renderHoldingsHealthBarHtml\(h\) \+\s*'\s*<\/div>'/);
  assert.match(dev, /\.holdings-group-head[\s\S]*flex-wrap:\s*nowrap/);
  assert.match(dev, /\.holdings-more-btn[\s\S]*white-space:\s*nowrap/);
});

test('holdings more menu helpers and styles exist', () => {
  assert.match(dev, /function closeHoldingsMoreMenus/);
  assert.match(dev, /function toggleHoldingsMoreMenu/);
  assert.match(dev, /\.holdings-more-drop/);
  assert.match(dev, /\.holdings-more-btn/);
  assert.match(dev, /data-holdings-more-menu/);
});