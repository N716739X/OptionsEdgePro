import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import {
  canonicalSnapTradeJson,
  buildSignaturePayload,
  computeSnapTradeSignature,
  sortKeysDeep,
  snapTradeEnabled,
} from '../snaptrade.mjs';

test('canonical JSON matches SnapTrade docs example', () => {
  const payload = buildSignaturePayload(
    '/symbols',
    'clientId=YOUR_CLIENT_ID&timestamp=1715123456',
    { substring: 'AAPL' },
  );
  const canonical = canonicalSnapTradeJson(payload);
  assert.equal(
    canonical,
    '{"content":{"substring":"AAPL"},"path":"/symbols","query":"clientId=YOUR_CLIENT_ID&timestamp=1715123456"}',
  );
});

test('sortKeysDeep sorts nested keys', () => {
  const sorted = sortKeysDeep({ z: 1, content: { b: 2, a: 1 }, path: '/x' });
  assert.deepEqual(sorted, { content: { a: 1, b: 2 }, path: '/x', z: 1 });
});

test('HMAC-SHA256 signature matches Node reference for docs vector', async () => {
  const consumerKey = 'YOUR_CONSUMER_KEY';
  const canonical =
    '{"content":{"substring":"AAPL"},"path":"/symbols","query":"clientId=YOUR_CLIENT_ID&timestamp=1715123456"}';
  const ref = createHmac('sha256', consumerKey).update(canonical).digest('base64');
  const ours = await computeSnapTradeSignature(
    '/symbols',
    'clientId=YOUR_CLIENT_ID&timestamp=1715123456',
    consumerKey,
    { substring: 'AAPL' },
  );
  assert.equal(ours, ref);
});

test('empty body uses null content', () => {
  const payload = buildSignaturePayload('/accounts/all', 'clientId=x&timestamp=1', null);
  assert.equal(payload.content, null);
  assert.equal(canonicalSnapTradeJson(payload).includes('"content":null'), true);
});

test('snapTradeEnabled requires both secrets', () => {
  assert.equal(snapTradeEnabled({}), false);
  assert.equal(snapTradeEnabled({ SNAPTRADE_CLIENT_ID: 'a' }), false);
  assert.equal(snapTradeEnabled({ SNAPTRADE_CLIENT_ID: 'a', SNAPTRADE_CONSUMER_KEY: 'b' }), true);
});