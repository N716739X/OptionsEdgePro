import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  accountsHoldingsSyncSnapshot,
  holdingsCacheTtlMs,
  holdingsSyncIsReady,
  HOLDINGS_CACHE_MARKET_MS,
  HOLDINGS_SYNC_PENDING_CACHE_MS,
  MANUAL_REFRESH_COOLDOWN_MS,
  waitForHoldingsSyncAfterRefresh,
} from '../brokerage-holdings-sync.mjs';

test('MANUAL_REFRESH_COOLDOWN_MS is five minutes', () => {
  assert.equal(MANUAL_REFRESH_COOLDOWN_MS, 5 * 60 * 1000);
});

test('holdingsCacheTtl uses short TTL when sync pending', () => {
  const noonCtWednesday = new Date('2026-01-07T18:00:00Z'); // Wed 12:00 CT
  assert.equal(holdingsCacheTtlMs(noonCtWednesday, true), HOLDINGS_SYNC_PENDING_CACHE_MS);
  assert.equal(holdingsCacheTtlMs(noonCtWednesday, false), HOLDINGS_CACHE_MARKET_MS);
});

test('holdingsSyncIsReady when broker sync timestamp advances', () => {
  const before = { inProgress: false, latestSyncMs: 1000 };
  const after = { inProgress: false, latestSyncMs: 2000 };
  assert.equal(holdingsSyncIsReady(before, after), true);
});

test('holdingsSyncIsReady false while sync in progress', () => {
  const before = { inProgress: false, latestSyncMs: 1000 };
  const after = { inProgress: true, latestSyncMs: 1000 };
  assert.equal(holdingsSyncIsReady(before, after), false);
});

test('accountsHoldingsSyncSnapshot reads normalized E*TRADE-style positions sync', () => {
  const snap = accountsHoldingsSyncSnapshot([{
    sync: {
      source: 'positions',
      lastSuccessfulSyncMs: Date.parse('2026-12-29T14:23:00Z'),
      syncInProgress: false,
    },
  }]);
  assert.equal(snap.inProgress, false);
  assert.equal(snap.latestSyncMs, Date.parse('2026-12-29T14:23:00Z'));
});

test('waitForHoldingsSyncAfterRefresh polls until SnapTrade sync timestamp moves', async () => {
  let calls = 0;
  const sleepLog = [];
  const oldMs = Date.parse('2026-12-28T12:00:00Z');
  const newMs = Date.parse('2026-12-29T14:15:00Z');
  const accountsSeq = [
    [{ sync: { lastSuccessfulSyncMs: oldMs, syncInProgress: true } }],
    [{ sync: { lastSuccessfulSyncMs: oldMs, syncInProgress: true } }],
    [{ sync: { lastSuccessfulSyncMs: newMs, syncInProgress: false } }],
  ];
  const result = await waitForHoldingsSyncAfterRefresh({
    pollIntervalMs: 1,
    maxWaitMs: 50,
    sleep: async (ms) => { sleepLog.push(ms); },
    loadAccounts: async () => {
      const row = accountsSeq[Math.min(calls, accountsSeq.length - 1)];
      calls += 1;
      return row;
    },
    triggerRefresh: async () => {},
  });
  assert.equal(result.completed, true);
  assert.equal(result.timedOut, false);
  assert.ok(calls >= 2);
  const snap = accountsHoldingsSyncSnapshot(result.accounts);
  assert.equal(snap.inProgress, false);
  assert.ok(snap.latestSyncMs > Date.parse('2026-12-28T12:00:00Z'));
});

test('waitForHoldingsSyncAfterRefresh returns timedOut when sync never finishes', async () => {
  let calls = 0;
  const result = await waitForHoldingsSyncAfterRefresh({
    pollIntervalMs: 1,
    maxWaitMs: 5,
    sleep: async () => {},
    loadAccounts: async () => {
      calls += 1;
      return [{ sync: { sync_in_progress: true, last_successful_sync: '2026-12-28T12:00:00Z' } }];
    },
    triggerRefresh: async () => {},
  });
  assert.equal(result.completed, false);
  assert.equal(result.timedOut, true);
  assert.ok(calls >= 2);
});

test('holdings UI shows broker sync states and stops auto re-poll', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.match(dev, /E\*TRADE is still updating — checking again/);
  assert.match(dev, /Last synced from broker/);
  assert.match(dev, /HOLDINGS_BROKER_SYNC_MAX_POLLS/);
  assert.match(dev, /E\*TRADE last reported positions/);
  assert.match(dev, /data may be stale/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});