import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { latestClosedUs4hBarOpenMs } from '../mr-4h-schedule.mjs';
import {
  formatProactiveRollAlertMessage,
  planProactiveRollNotification,
  proactiveRollDedupeKey,
  proactiveRollWindowUi,
  rollWindowOpenFromMr,
} from '../holding-roll-auto.mjs';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

const SKHY = { strategy: 'MSL', symbol: 'SKHY', legs: [{ id: 'a', units: 1 }] };

test('rollWindowOpenFromMr opens at MR -2 and respects stale', () => {
  const barKey = latestClosedUs4hBarOpenMs();
  const fresh = rollWindowOpenFromMr({
    value: -2.1,
    barKey,
    updatedAt: Date.now(),
  }, false);
  assert.equal(fresh.open, true);
  assert.equal(fresh.stale, false);

  const stale = rollWindowOpenFromMr({
    value: -2.1,
    barKey,
    updatedAt: Date.now() - 8 * 24 * 60 * 60 * 1000,
  }, false);
  assert.equal(stale.open, false);
  assert.equal(stale.stale, true);
});

test('planProactiveRollNotification fires on window open and dedupes per bar', () => {
  const mrMap = {
    SKHY: { value: -2.1, barKey: latestClosedUs4hBarOpenMs(), updatedAt: Date.now() },
  };
  const dedupeKeys = new Set();
  const first = planProactiveRollNotification({
    group: SKHY,
    mrMap,
    dedupeKeys,
    nowMs: Date.now(),
  });
  assert.equal(first.fire, true);
  assert.ok(first.message && first.message.includes('roll window open'));
  dedupeKeys.add(first.dedupeKey);
  const second = planProactiveRollNotification({
    group: SKHY,
    mrMap,
    dedupeKeys,
    nowMs: Date.now(),
  });
  assert.equal(second.fire, false);
  assert.equal(second.dedupeKey, first.dedupeKey);
});

test('planProactiveRollNotification does not fire when MR missing on stale record', () => {
  const plan = planProactiveRollNotification({
    group: SKHY,
    mrMap: { SKHY: null },
    dedupeKeys: new Set(),
  });
  assert.equal(plan.fire, false);
});

test('proactiveRollWindowUi badge and primary plan roll flag', () => {
  const open = proactiveRollWindowUi(true);
  assert.match(open.badgeHtml, /Roll window open/);
  assert.equal(open.planRollPrimary, true);
  assert.equal(proactiveRollWindowUi(false).planRollPrimary, false);
});

test('formatProactiveRollAlertMessage includes symbol and strategy', () => {
  const msg = formatProactiveRollAlertMessage(SKHY, { mrVal: -2.1, mrDeep: true, buyDivConfirmed: false }, { atSupport: true });
  assert.match(msg, /SKHY MSL/);
  assert.match(msg, /Plan a roll/);
});

test('proactiveRollDedupeKey scopes by group and MR bar', () => {
  const a = proactiveRollDedupeKey('g1', 99, false);
  const b = proactiveRollDedupeKey('g1', 100, false);
  assert.notEqual(a, b);
});

test('marketwatch-dev wires roll evaluate and badge styles', () => {
  assert.match(dev, /hraRollWindowOpenFromMr/);
  assert.match(dev, /scheduleProactiveRollEvaluate/);
  assert.match(dev, /api\/holding-roll-evaluate/);
  assert.match(dev, /\.holdings-roll-window-badge/);
});