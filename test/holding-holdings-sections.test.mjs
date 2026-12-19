import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  bucketStrategyGroups,
  holdingsEmptySectionInnerHtml,
  HOLDINGS_INCOME_STRATEGY_KEYS,
} from '../holding-holdings-sections.mjs';

test('Collar group buckets to Collar section key', () => {
  const collar = {
    strategy: 'Collar',
    symbol: 'AAPL',
    legs: [],
    expiry: '2026-06-20',
    putStrike: 180,
    callStrike: 220,
  };
  const { byStrat } = bucketStrategyGroups([collar, { strategy: 'CC', symbol: 'X', legs: [] }]);
  assert.equal(byStrat.Collar.length, 1);
  assert.equal(byStrat.Collar[0].symbol, 'AAPL');
  assert.equal(byStrat.CC.length, 1);
});

test('income strategy keys include Collar after CC', () => {
  const cc = HOLDINGS_INCOME_STRATEGY_KEYS.indexOf('CC');
  const collar = HOLDINGS_INCOME_STRATEGY_KEYS.indexOf('Collar');
  assert.ok(cc >= 0 && collar === cc + 1);
});

test('Collar empty hint mentions roll through cap', () => {
  const html = holdingsEmptySectionInnerHtml('Collar');
  assert.match(html, /None/);
  assert.match(html, /rolls the collar forward/);
});

test('marketwatch holdings UI lists Collars section after Covered Calls', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  const cc = dev.indexOf("title: 'Covered Calls'");
  const collar = dev.indexOf("title: 'Collars', key: 'Collar'");
  assert.ok(cc > 0 && collar > cc, 'Collars section should follow Covered Calls');
  assert.ok(!dev.includes('byStrat.Collar.concat(customGroups'), 'Collar should not live under Other');
});