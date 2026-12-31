import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  OPEN_MR_DISPLAY_ENABLED_DEFAULT,
  isOpenMrDisplayEnabled,
} from '../open-mr-config.mjs';

test('Open MR display defaults off', () => {
  assert.equal(OPEN_MR_DISPLAY_ENABLED_DEFAULT, false);
  assert.equal(isOpenMrDisplayEnabled({}), false);
  assert.equal(isOpenMrDisplayEnabled(null), false);
  assert.equal(isOpenMrDisplayEnabled({ OPEN_MR_DISPLAY_ENABLED: 'false' }), false);
});

test('Open MR display enables only with explicit env', () => {
  assert.equal(isOpenMrDisplayEnabled({ OPEN_MR_DISPLAY_ENABLED: 'true' }), true);
  assert.equal(isOpenMrDisplayEnabled({ OPEN_MR_DISPLAY_ENABLED: '1' }), true);
  assert.equal(isOpenMrDisplayEnabled({ OPEN_MR_DISPLAY_ENABLED: true }), true);
});