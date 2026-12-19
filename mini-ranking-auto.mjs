/**
 * Pure helpers for strategy-tab auto-open (top mini-ranking card).
 * Keep in sync with the copies inlined in marketwatch-dev.html / index.html.
 */

export function miniRankingAutoEligible(d, strategy, gradeSnapshot) {
  if (!d || d.loading) return false;
  if (d.phase == null || d.phase < 1) return false;
  if (strategy === 'msl' && d.phase < 3 && !d.mslChainStale && d.phase3Failed) return false;
  if (strategy === 'synth' && d.synthChainIncomplete && !d.synthChainStale) return false;
  var g = gradeSnapshot(d, strategy);
  return g.total > 0;
}

export function pickTopMiniRankingTicker(tickerList, strategy, cardData, gradeSnapshot, byGradeSort) {
  var loaded = tickerList.filter(function (t) {
    return miniRankingAutoEligible(cardData[t], strategy, gradeSnapshot);
  });
  loaded.sort(byGradeSort(strategy));
  return loaded[0] || null;
}

/**
 * Decide whether to load a ticker when visiting a strategy analyzer tab.
 * @returns {{ action: 'load'|'none'|'wait', ticker?: string, markAutoDone?: boolean }}
 */
export function resolveAutoOpenTicker(opts) {
  var explicit = opts.explicitSessionTicker || null;
  var autoDone = !!opts.autoDoneThisVisit;
  var top = opts.topRatedTicker || null;
  var showing = opts.currentAnalyzerTicker || null;

  if (explicit) {
    if (showing === explicit) return { action: 'none', markAutoDone: true };
    return { action: 'load', ticker: explicit, markAutoDone: true };
  }
  if (autoDone) return { action: 'none' };
  if (top) return { action: 'load', ticker: top, markAutoDone: true };
  return { action: 'wait' };
}