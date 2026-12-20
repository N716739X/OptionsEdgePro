/** Whether Find Best → Grade Mine should fill a strike field (respect per-ticker edits). */
export function shouldPrefillGradeField(editState, ticker, field) {
  const t = String(ticker || '').toUpperCase();
  if (!editState || editState.ticker !== t) return true;
  return !editState[field];
}

export function gradeStrikeEditStateForTicker(ticker) {
  return {
    ticker: String(ticker || '').toUpperCase(),
    call: false,
    sold: false,
    bought: false,
    put: false,
  };
}