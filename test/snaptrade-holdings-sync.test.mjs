import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  normalizeAccountHoldingsSync,
  normalizeAccountsResponse,
  parseSnapTradeSyncTimestamp,
} from '../snaptrade-holdings.mjs';

test('parseSnapTradeSyncTimestamp parses SnapTrade space-separated ISO', () => {
  const ms = parseSnapTradeSyncTimestamp('2024-06-28 18:42:46.561408+00:00');
  assert.ok(ms > Date.parse('2024-06-01'));
});

test('normalizeAccountHoldingsSync reads sync_status.positions from list accounts', () => {
  const sync = normalizeAccountHoldingsSync({
    positions: '2026-12-28 14:00:00.000000+00:00',
    balances: '2026-12-28 14:00:00.000000+00:00',
    transactions: { initial_sync_completed: true, last_successful_sync: '2026-12-27' },
  });
  assert.equal(sync.source, 'positions');
  assert.ok(sync.lastSuccessfulSyncMs > 0);
  assert.equal(sync.syncInProgress, false);
});

test('normalizeAccountsResponse attaches normalized sync on investment accounts', () => {
  const accounts = normalizeAccountsResponse({
    results: [{
      kind: 'investment',
      id: 'acct-1',
      name: 'Brokerage',
      brokerage_authorization: 'auth-1',
      sync_status: { positions: '2026-12-29 14:23:00.000000+00:00' },
    }],
  });
  assert.equal(accounts.length, 1);
  assert.ok(accounts[0].sync.lastSuccessfulSyncMs > 0);
});