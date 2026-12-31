import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accessDecision } from '../worker.js';

test('accessDecision treats admin as authorized for calibration route guard', () => {
  const now = Math.floor(Date.now() / 1000);
  const admin = accessDecision({ email: 'mattdavis@whiskerseeker.com', subscription_status: 'inactive' }, now);
  assert.equal(admin.ok, true);
  assert.equal(admin.admin, true);
  const user = accessDecision({ email: 'other@example.com', subscription_status: 'inactive' }, now);
  assert.equal(user.ok, false);
});