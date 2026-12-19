import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('grouped holdings use Manage not Analyze', () => {
  assert.match(dev, /onclick="manageHoldingGroup\(/);
  assert.doesNotMatch(dev, /analyzeHoldingGroup/);
  assert.doesNotMatch(dev, />Analyze<\/button>/);
});

test('holding manage modal and SYNC block exist', () => {
  assert.match(dev, /id="holding-manage-modal"/);
  assert.match(dev, /computeHoldingManageSnapshotFront/);
  assert.match(dev, /SYNC: holding-manage/);
  assert.match(dev, /HOLDING_MANAGE_SYNC_START/);
  assert.match(dev, /What to do now/);
  assert.match(dev, /holdingManageSetLauraAlerts/);
  assert.match(dev, /hmLauraAlertPresets/);
});

test('holdings trade cards show alert badge and expandable list', () => {
  assert.match(dev, /renderHoldingsAlertBadgeHtml/);
  assert.match(dev, /HOLDING_ALERT_CHECK_SCHEDULE/);
  assert.match(dev, /toggleHoldingGroupAlerts/);
  assert.match(dev, /All set ✓/);
  assert.match(dev, /HOLDING_ALERT_DISPLAY_SYNC_START/);
});