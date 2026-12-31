import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const src = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');

test('scheduled cron runs IA MR calibration after holding alerts', () => {
  assert.match(src, /runIaMrCalibrationCron/);
  assert.match(src, /runHoldingAlertCron/);
  const scheduled = src.slice(src.indexOf('async scheduled(event'), src.indexOf('async fetch(request'));
  assert.ok(scheduled.indexOf('runHoldingAlertCron') < scheduled.indexOf('runIaMrCalibrationCron'));
});