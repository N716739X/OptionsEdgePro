import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  CC_MIN_OTM_PCT,
  ccStrikeTooClose,
  ccStrikeTooCloseSuggestion,
  pickCoveredCallStrike,
} from '../worker.js';

test('resistance under 2% OTM at resistance strike suggests next chain strike >= 2% OTM', () => {
  const spot = 511.3;
  const resistance = 514.61;
  const strike = 515;
  const chain = [500, 510, 515, 520, 525, 530];
  assert.equal(ccStrikeTooClose(strike, spot), true);
  assert.equal(pickCoveredCallStrike(chain, resistance, spot).strike, 515);
  const sugg = ccStrikeTooCloseSuggestion({
    strike,
    price: spot,
    resistance,
    strikes: chain,
  });
  assert.equal(sugg.mode, 'min_otm_resistance_low');
  assert.equal(sugg.suggestedStrike, 525);
  assert.notEqual(sugg.suggestedStrike, strike);
  assert.equal(sugg.resistanceUnder2Otm, true);
  const minFloor = spot * (1 + CC_MIN_OTM_PCT);
  assert.ok(sugg.suggestedStrike >= minFloor);
});

test('too-close strike with resistance pick >= 2% OTM suggests resistance strike', () => {
  const spot = 100;
  const resistance = 110;
  const strike = 101;
  const chain = [95, 100, 101, 105, 110, 115];
  assert.equal(ccStrikeTooClose(strike, spot), true);
  const resistStrike = pickCoveredCallStrike(chain, resistance, spot).strike;
  assert.equal(resistStrike, 110);
  const sugg = ccStrikeTooCloseSuggestion({
    strike,
    price: spot,
    resistance,
    strikes: chain,
  });
  assert.equal(sugg.mode, 'resistance');
  assert.equal(sugg.suggestedStrike, 110);
  assert.notEqual(sugg.suggestedStrike, strike);
});

test('no chain strike >= 2% OTM yields fallback without repeating current strike', () => {
  const spot = 100;
  const resistance = 101;
  const strike = 101;
  const chain = [95, 100, 101];
  assert.equal(ccStrikeTooClose(strike, spot), true);
  const sugg = ccStrikeTooCloseSuggestion({
    strike,
    price: spot,
    resistance,
    strikes: chain,
  });
  assert.equal(sugg.mode, 'fallback');
  assert.equal(sugg.suggestedStrike, null);
  assert.ok(sugg.minOtmFloor > strike);
  assert.notEqual(sugg.suggestedStrike, strike);
});