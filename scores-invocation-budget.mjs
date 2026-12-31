/**
 * Cloudflare Worker subrequest budget for POST /api/scores (fetch + D1).
 */

export const SCORES_MAX_TICKERS_PER_REQUEST = 3;
export const CLOUDFLARE_SUBREQUEST_LIMIT = 50;
export const SCORES_SUBREQUEST_BUDGET = 48;
export const SCORES_SUBREQUEST_CACHE_RESERVE = 12;

export function isSubrequestLimitError(message) {
  return /too many subrequests/i.test(String(message || ''));
}

export function createScoresInvocationBudget(max = SCORES_SUBREQUEST_BUDGET) {
  return {
    max: Number(max) || SCORES_SUBREQUEST_BUDGET,
    used: 0,
    fetch: 0,
    d1: 0,
  };
}

export function budgetSpend(budget, kind = 'fetch', n = 1) {
  if (!budget) return;
  const k = Number(n) || 0;
  budget.used += k;
  if (kind === 'd1') budget.d1 += k;
  else budget.fetch += k;
}

export function budgetRemaining(budget) {
  if (!budget) return SCORES_SUBREQUEST_BUDGET;
  return Math.max(0, budget.max - budget.used);
}

export function shouldPreferScoreCache(budget) {
  return budget != null && budgetRemaining(budget) <= SCORES_SUBREQUEST_CACHE_RESERVE;
}

export function partitionScoresRequest(tickers, maxPerRequest = SCORES_MAX_TICKERS_PER_REQUEST) {
  const norm = (tickers || []).map((t) => String(t || '').toUpperCase()).filter(Boolean);
  const cap = Math.max(1, Number(maxPerRequest) || SCORES_MAX_TICKERS_PER_REQUEST);
  const toScore = norm.slice(0, cap);
  const retry = norm.slice(cap).map((ticker) => ({
    ticker,
    retry: true,
    retryReason: 'scores_batch_limit',
  }));
  return { toScore, retry };
}

export function hasMisleadingEmptyExpirationsLeaps(row) {
  if (!row) return false;
  const u = [row.mslLeapsUnavailable, row.synthLeapsUnavailable].filter(Boolean).join(' | ');
  return /no option expirations listed/i.test(u);
}

export function needsSubrequestCacheFallback(row, budget, errMsg) {
  if (isSubrequestLimitError(errMsg)) return true;
  if (shouldPreferScoreCache(budget) && hasMisleadingEmptyExpirationsLeaps(row)) return true;
  if (row && row._scoresBudgetExhausted && hasMisleadingEmptyExpirationsLeaps(row)) return true;
  return false;
}

export function stripMisleadingLeapsUnavailable(row) {
  if (!row || typeof row !== 'object') return row;
  if (!hasMisleadingEmptyExpirationsLeaps(row)) return row;
  const out = Object.assign({}, row);
  if (/no option expirations listed/i.test(String(out.mslLeapsUnavailable || ''))) out.mslLeapsUnavailable = null;
  if (/no option expirations listed/i.test(String(out.synthLeapsUnavailable || ''))) out.synthLeapsUnavailable = null;
  return out;
}

export function wrapDbForSubrequestBudget(db, budget) {
  if (!db || !budget) return db;
  const orig = db.prepare.bind(db);
  db.prepare = function prepare(sql) {
    const stmt = orig(sql);
    const wrap = (method) => {
      const fn = stmt[method];
      if (typeof fn !== 'function') return fn;
      return async function wrapped(...args) {
        budgetSpend(budget, 'd1', 1);
        return fn.apply(stmt, args);
      };
    };
    stmt.run = wrap('run');
    stmt.first = wrap('first');
    stmt.all = wrap('all');
    return stmt;
  };
  return db;
}

/**
 * Counts each outbound fetch the scoring stack performs (not in-memory cache hits).
 */
export function attachScoresBudgetToEnv(env, budget) {
  if (!env || !budget) return env;
  const scoringEnv = Object.assign({}, env, {
    DB: wrapDbForSubrequestBudget(env.DB, budget),
    SCORES_INVOCATION_BUDGET: budget,
  });
  return scoringEnv;
}