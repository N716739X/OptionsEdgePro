import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  miniRankingAutoEligible,
  pickTopMiniRankingTicker,
  resolveAutoOpenTicker,
} from '../mini-ranking-auto.mjs';

function stubGrade(d, strategy) {
  if (strategy === 'put') return { grade: 'A', score: d.putScore || 0, total: d.putTotal || 0 };
  if (strategy === 'cc') return { grade: 'B', score: d.ccScore || 0, total: d.ccTotal || 0 };
  return { grade: 'C', score: 0, total: 0 };
}

function makeStubSort(cardData) {
  return function (strategy) {
    return function (a, b) {
      var da = stubGrade(cardData[a], strategy), db = stubGrade(cardData[b], strategy);
      return (db.score / (db.total || 1)) - (da.score / (da.total || 1));
    };
  };
}

test('miniRankingAutoEligible skips loading, unscored, and chain-failed tickers', () => {
  assert.equal(miniRankingAutoEligible({ loading: true, phase: 2 }, 'put', stubGrade), false);
  assert.equal(miniRankingAutoEligible({ loading: false, phase: 0 }, 'put', stubGrade), false);
  assert.equal(
    miniRankingAutoEligible({ loading: false, phase: 2, putScore: 80, putTotal: 10 }, 'put', stubGrade),
    true,
  );
  assert.equal(
    miniRankingAutoEligible({ loading: false, phase: 2, putScore: 0, putTotal: 0 }, 'put', stubGrade),
    false,
  );
  assert.equal(
    miniRankingAutoEligible(
      { loading: false, phase: 2, phase3Failed: true, mslChainStale: false },
      'msl',
      stubGrade,
    ),
    false,
  );
  assert.equal(
    miniRankingAutoEligible(
      { loading: false, phase: 2, synthChainIncomplete: true, synthChainStale: false },
      'synth',
      stubGrade,
    ),
    false,
  );
});

test('pickTopMiniRankingTicker returns highest scored eligible ticker', () => {
  var tickers = ['AAA', 'BBB', 'CCC'];
  var cardData = {
    AAA: { loading: false, phase: 2, putScore: 70, putTotal: 10 },
    BBB: { loading: false, phase: 2, putScore: 90, putTotal: 10 },
    CCC: { loading: true, phase: 1 },
  };
  assert.equal(
    pickTopMiniRankingTicker(tickers, 'put', cardData, stubGrade, makeStubSort(cardData)),
    'BBB',
  );
});

test('resolveAutoOpenTicker honors explicit pick, then one-shot auto, then wait', () => {
  assert.deepEqual(resolveAutoOpenTicker({
    explicitSessionTicker: 'NVDA',
    autoDoneThisVisit: false,
    topRatedTicker: 'AVGO',
    currentAnalyzerTicker: null,
  }), { action: 'load', ticker: 'NVDA', markAutoDone: true });

  assert.deepEqual(resolveAutoOpenTicker({
    explicitSessionTicker: 'NVDA',
    autoDoneThisVisit: false,
    topRatedTicker: 'AVGO',
    currentAnalyzerTicker: 'NVDA',
  }), { action: 'none', markAutoDone: true });

  assert.deepEqual(resolveAutoOpenTicker({
    explicitSessionTicker: null,
    autoDoneThisVisit: false,
    topRatedTicker: 'AVGO',
    currentAnalyzerTicker: null,
  }), { action: 'load', ticker: 'AVGO', markAutoDone: true });

  assert.deepEqual(resolveAutoOpenTicker({
    explicitSessionTicker: null,
    autoDoneThisVisit: true,
    topRatedTicker: 'AVGO',
    currentAnalyzerTicker: null,
  }), { action: 'none' });

  assert.deepEqual(resolveAutoOpenTicker({
    explicitSessionTicker: null,
    autoDoneThisVisit: false,
    topRatedTicker: null,
    currentAnalyzerTicker: null,
  }), { action: 'wait' });
});

test('marketwatch-dev embeds strategy-tab auto-open helpers', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.match(dev, /function maybeAutoOpenAnalyzerTab\(/);
  assert.match(dev, /function runStrategyAnalyzerForTab\(/);
  assert.match(dev, /function pickTopMiniRankingTicker\(/);
  assert.match(dev, /loads the top-rated setup automatically/);
});