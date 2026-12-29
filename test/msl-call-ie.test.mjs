import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  MSL_CALL_IE_AMBER_MSG,
  evaluateCallIntrinsicExtrinsic,
} from '../msl-call-ie.mjs';

test('call I/E 45–55% is green pass', () => {
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.50), { pass: true, amber: false });
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.45), { pass: true, amber: false });
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.55), { pass: true, amber: false });
});

test('call I/E edge bands pass with amber', () => {
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.42), { pass: true, amber: true });
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.58), { pass: true, amber: true });
  assert.deepEqual(MSL_CALL_IE_AMBER_MSG, "off Laura's 50/50 target");
});

test('call I/E outside 40–60% fails', () => {
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.39), { pass: false, amber: false });
  assert.deepEqual(evaluateCallIntrinsicExtrinsic(0.61), { pass: false, amber: false });
});