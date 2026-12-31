/**
 * Dashboard Top-4 card error labels — strategy-aware (CSP/CC vs LEAPS strategies).
 * SYNC: marketwatch-dev.html dashScoreBadge*
 */

export function normalizeDashboardErrorLabel(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'No data';
  if (/scoring timed out|timed out for/i.test(s)) return 'Scoring timed out';
  if (/no option chain/i.test(s)) return 'No option chain data';
  if (/no leaps chain/i.test(s)) return 'No LEAPS chain data';
  if (/could not load option chains/i.test(s)) return 'No option chain data';
  if (/msl scoring failed/i.test(s)) return 'MSL scoring failed';
  if (s.length <= 36) return s;
  return 'No data';
}

/** LEAPS-chain failure copy — SL / Synth / MSL only. */
export function normalizeLeapsChainErrorLabel(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'No LEAPS chain data';
  if (/scoring timed out|timed out for/i.test(s)) return 'Scoring timed out';
  if (/no leaps|pickleaps|no chain data/i.test(s)) return 'No LEAPS chain data';
  if (/no option chain|could not load option chains/i.test(s)) return 'No LEAPS chain data';
  return normalizeDashboardErrorLabel(s);
}

/**
 * @param {object} d cardData row
 * @param {'put'|'cc'|'synth'|'msl'} strategy
 * @returns {string|null} badge override, or null to use normal structure badge
 */
export function dashboardStrategyErrorBadge(d, strategy) {
  if (!d || d.loading) return null;
  const phase = d.phase != null ? d.phase : 0;
  if (d.scoreError && phase < 2) return null;
  if (d.scoreError) return normalizeDashboardErrorLabel(d.scoreError);

  if (strategy === 'put' || strategy === 'cc') {
    if (phase < 2 && !d.price) return 'Scoring…';
    return null;
  }
  if (strategy === 'synth') {
    if (d.synthChainError) return normalizeLeapsChainErrorLabel(d.synthChainError);
    if (d.synthChainIncomplete && !d.synthChainStale) return 'No LEAPS chain data';
    if (phase < 3 && !d.synthChainStale && d.phase3Failed) return 'No LEAPS chain data';
    if (phase < 3 && !d.synthChainStale) return 'Scoring…';
    return null;
  }
  if (strategy === 'msl') {
    if (d.mslChainError) return normalizeLeapsChainErrorLabel(d.mslChainError);
    if (phase < 3 && !d.mslChainStale && d.phase3Failed) return 'No LEAPS chain data';
    if (phase < 3 && !d.mslChainStale) return 'Scoring…';
    return null;
  }
  return null;
}