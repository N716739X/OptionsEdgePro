import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  computeMslRollVerdict,
  formatRollLegPlain,
  planRollChecklistState,
} from '../msl-roll-verdict.mjs';

test('computeMslRollVerdict wait when MR high', () => {
  const v = computeMslRollVerdict({
    ticker: 'SLV',
    isSlRoll: false,
    hasMR: true,
    mr: 0.8,
    buyDivConfirmed: false,
    confluence: false,
    callStrike: 55,
    putStrike: 50,
    bestCall: null,
    bestPut: null,
  });
  assert.equal(v.kind, 'wait');
  assert.match(v.headline, /Wait/i);
  assert.match(v.reason, /MR is \+0\.8/);
});

test('computeMslRollVerdict wait when MR unknown', () => {
  const v = computeMslRollVerdict({
    ticker: 'SLV',
    isSlRoll: false,
    hasMR: false,
    mr: NaN,
    buyDivConfirmed: false,
    confluence: false,
    callStrike: 55,
    putStrike: 50,
    bestCall: null,
    bestPut: null,
  });
  assert.equal(v.kind, 'wait');
  assert.match(v.reason, /No MR reading for SLV/);
});

test('computeMslRollVerdict window open but no passing strike', () => {
  const v = computeMslRollVerdict({
    ticker: 'SLV',
    isSlRoll: false,
    hasMR: true,
    mr: -2.1,
    buyDivConfirmed: false,
    confluence: true,
    callStrike: 55,
    putStrike: 50,
    bestCall: null,
    bestPut: null,
  });
  assert.equal(v.kind, 'window_no_price');
  assert.match(v.headline, /cheap enough/i);
});

test('computeMslRollVerdict roll now with call and put for MSL', () => {
  const v = computeMslRollVerdict({
    ticker: 'SLV',
    isSlRoll: false,
    hasMR: true,
    mr: -2.2,
    buyDivConfirmed: false,
    confluence: false,
    callStrike: 55,
    putStrike: 50,
    bestCall: { strike: 50, amount: 1.2, isCredit: false, viable: true },
    bestPut: { strike: 45, amount: 0.8, isCredit: true, viable: true },
  });
  assert.equal(v.kind, 'roll_now');
  assert.match(v.headline, /Roll now/i);
  assert.match(v.headline, /\$55 call/i);
  assert.match(v.headline, /\$50 call/i);
  assert.match(v.headline, /\$50 put/i);
  assert.match(v.headline, /\$45 put/i);
});

test('computeMslRollVerdict roll now SL call only', () => {
  const v = computeMslRollVerdict({
    ticker: 'SLV',
    isSlRoll: true,
    hasMR: true,
    mr: -2.5,
    buyDivConfirmed: false,
    confluence: false,
    callStrike: 55,
    putStrike: null,
    bestCall: { strike: 52, amount: 0.9, isCredit: false, viable: true },
    bestPut: null,
  });
  assert.equal(v.kind, 'roll_now');
  assert.equal(v.rollLines.length, 1);
  assert.doesNotMatch(v.headline, /put/i);
});

test('planRollChecklistState', () => {
  const c = planRollChecklistState({ mrDeep: true, buyDivConfirmed: false, confluence: true });
  assert.equal(c.bottomMr, true);
  assert.equal(c.buyDiv, false);
  assert.equal(c.confluence, true);
});

test('computeMslRollVerdict roll now on buy divergence without MR', () => {
  const v = computeMslRollVerdict({
    ticker: 'SLV',
    isSlRoll: true,
    hasMR: false,
    mr: NaN,
    buyDivConfirmed: true,
    confluence: false,
    callStrike: 55,
    putStrike: null,
    bestCall: { strike: 50, amount: 0.5, isCredit: false, viable: true },
    bestPut: null,
  });
  assert.equal(v.kind, 'roll_now');
});

test('formatRollLegPlain uses plain debit wording', () => {
  const line = formatRollLegPlain({
    leg: 'call',
    fromStrike: 55,
    toStrike: 50,
    amount: 1.25,
    isCredit: false,
  });
  assert.match(line, /Sell \$55 call, buy \$50 call/);
  assert.match(line, /debit/);
  assert.doesNotMatch(line, /width/i);
});