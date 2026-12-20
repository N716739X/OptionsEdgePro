/** Pure watchlist splice reorder (strip + tests). */
export function reorderWatchlistTickers(list, dragged, insertIndex) {
  const tickers = Array.isArray(list) ? list.slice() : [];
  const from = tickers.indexOf(dragged);
  if (from < 0) return { tickers, changed: false };
  let idx = insertIndex == null || insertIndex < 0 ? 0 : insertIndex;
  if (idx > tickers.length) idx = tickers.length;
  const same = idx === from || idx === from + 1;
  if (same) return { tickers, changed: false };
  tickers.splice(from, 1);
  if (from < idx) idx--;
  tickers.splice(idx, 0, dragged);
  return { tickers, changed: true };
}