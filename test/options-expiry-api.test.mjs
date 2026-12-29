import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  chainExpirationParam,
  expiryDisplayBroker,
  matchApiExpiry,
} from '../options-expiry-api.mjs';

test('expiryDisplayBroker shifts Thursday settlement to Friday label', () => {
  assert.equal(expiryDisplayBroker('2029-01-18'), '2029-01-19');
  assert.equal(expiryDisplayBroker('2029-01-19'), '2029-01-19');
});

test('matchApiExpiry maps broker Friday back to API Thursday', () => {
  const raw = ['2029-01-18', '2028-06-15'];
  assert.equal(matchApiExpiry(raw, '2029-01-19'), '2029-01-18');
  assert.equal(matchApiExpiry(raw, '2029-01-18'), '2029-01-18');
  assert.equal(chainExpirationParam('2029-01-19', raw), '2029-01-18');
});