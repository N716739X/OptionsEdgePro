/**
 * Wait for SnapTrade holdings sync after POST /authorizations/{id}/refresh.
 */

export const HOLDINGS_CACHE_MARKET_MS = 30 * 60 * 1000;
export const HOLDINGS_CACHE_OFF_MS = 24 * 60 * 60 * 1000;
export const HOLDINGS_SYNC_PENDING_CACHE_MS = 2 * 60 * 1000;
export const MANUAL_REFRESH_COOLDOWN_MS = 5 * 60 * 1000;
export const HOLDINGS_SYNC_POLL_MS = 3000;
export const HOLDINGS_SYNC_MAX_WAIT_MS = 45000;

/** Mon–Fri 8:30 AM – 3:00 PM Central — matches worker dashboard clock. */
export function isUsOptionsMarketHoursCT(now = new Date()) {
  const month = now.getUTCMonth() + 1;
  const offset = (month > 3 && month < 11) ? -5 : -6;
  const ct = new Date(now.getTime() + offset * 3600000);
  const dow = ct.getUTCDay();
  if (dow === 0 || dow === 6) return false;
  const mins = ct.getUTCHours() * 60 + ct.getUTCMinutes();
  return mins >= 8 * 60 + 30 && mins < 15 * 60;
}

export function holdingsCacheTtlMs(now = new Date(), syncPending = false) {
  if (syncPending) return HOLDINGS_SYNC_PENDING_CACHE_MS;
  return isUsOptionsMarketHoursCT(now) ? HOLDINGS_CACHE_MARKET_MS : HOLDINGS_CACHE_OFF_MS;
}

export function parseHoldingsSyncBlock(block) {
  if (!block || typeof block !== 'object') {
    return { inProgress: false, lastSuccessfulSyncMs: null };
  }
  const raw = block.last_successful_sync || block.lastSuccessfulSync || null;
  let lastSuccessfulSyncMs = null;
  if (raw != null) {
    const t = Date.parse(String(raw));
    if (Number.isFinite(t)) lastSuccessfulSyncMs = t;
  }
  const inProgress = !!(block.sync_in_progress || block.syncInProgress);
  return { inProgress, lastSuccessfulSyncMs };
}

/** @param {Array<{ sync?: object }>} accounts — normalized accounts from SnapTrade */
export function accountsHoldingsSyncSnapshot(accounts) {
  let inProgress = false;
  let latestSyncMs = null;
  for (const acct of accounts || []) {
    const st = parseHoldingsSyncBlock(acct.sync);
    if (st.inProgress) inProgress = true;
    if (st.lastSuccessfulSyncMs != null) {
      if (latestSyncMs == null || st.lastSuccessfulSyncMs > latestSyncMs) {
        latestSyncMs = st.lastSuccessfulSyncMs;
      }
    }
  }
  return { inProgress, latestSyncMs };
}

/**
 * SnapTrade refresh is done when holdings are not syncing and the broker timestamp moved forward
 * (or a prior in-progress cycle finished).
 */
export function holdingsSyncIsReady(before, after) {
  if (!after || after.inProgress) return false;
  if (before && before.inProgress) return true;
  const b = before && before.latestSyncMs != null ? before.latestSyncMs : 0;
  const a = after.latestSyncMs != null ? after.latestSyncMs : 0;
  return a > b;
}

/**
 * Poll accounts until holdings sync settles or timeout.
 * @param {{
 *   loadAccounts: () => Promise<Array>,
 *   triggerRefresh: (accounts: Array) => Promise<void>,
 *   sleep?: (ms: number) => Promise<void>,
 *   pollIntervalMs?: number,
 *   maxWaitMs?: number,
 * }} opts
 */
export async function waitForHoldingsSyncAfterRefresh(opts) {
  const sleep = opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const pollIntervalMs = opts.pollIntervalMs ?? HOLDINGS_SYNC_POLL_MS;
  const maxWaitMs = opts.maxWaitMs ?? HOLDINGS_SYNC_MAX_WAIT_MS;

  const initialAccounts = await opts.loadAccounts();
  const before = accountsHoldingsSyncSnapshot(initialAccounts);
  await opts.triggerRefresh(initialAccounts);

  const deadline = Date.now() + maxWaitMs;
  let accounts = initialAccounts;
  let after = accountsHoldingsSyncSnapshot(accounts);

  if (holdingsSyncIsReady(before, after)) {
    return { completed: true, timedOut: false, accounts, before, after };
  }

  while (Date.now() < deadline) {
    await sleep(pollIntervalMs);
    accounts = await opts.loadAccounts();
    after = accountsHoldingsSyncSnapshot(accounts);
    if (holdingsSyncIsReady(before, after)) {
      return { completed: true, timedOut: false, accounts, before, after };
    }
  }

  accounts = await opts.loadAccounts();
  after = accountsHoldingsSyncSnapshot(accounts);
  const completed = holdingsSyncIsReady(before, after);
  return { completed, timedOut: !completed, accounts, before, after };
}