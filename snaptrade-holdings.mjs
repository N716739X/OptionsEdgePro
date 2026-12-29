/** Normalize SnapTrade V2 positions into app holdings rows. */

const STOCK_LIKE = new Set([
  'stock', 'etf', 'adr', 'preferred_stock', 'cef', 'mutualfund', 'other',
]);

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function underlyingSymbol(instrument) {
  if (!instrument) return null;
  if (instrument.kind === 'option' && instrument.underlying) {
    const u = instrument.underlying;
    return (u.raw_symbol || u.symbol || '').toUpperCase().replace(/\s.*/, '') || null;
  }
  const sym = instrument.raw_symbol || instrument.symbol;
  return sym ? String(sym).toUpperCase().replace(/\s.*/, '') : null;
}

export function normalizeSnapTradePosition(pos, accountMeta) {
  if (!pos || !pos.instrument) return null;
  const inst = pos.instrument;
  const units = num(pos.units);
  if (units == null || units === 0) return null;
  const qty = Math.abs(units);
  const side = units > 0 ? 'long' : 'short';
  const avgCost = num(pos.cost_basis);
  const price = num(pos.price);
  const openPnl = num(pos.open_pnl);
  const isOption = inst.kind === 'option';
  const mult = isOption ? 100 : 1;
  const marketValue = price != null && units != null ? units * price * mult : null;
  const accountId = accountMeta && accountMeta.id;
  const accountName = accountMeta && (accountMeta.name || accountMeta.institution_name);

  if (inst.kind === 'option') {
    const right = (inst.option_type === 'PUT') ? 'put' : 'call';
    const strike = num(inst.strike_price);
    return {
      id: `${accountId || 'acct'}|${inst.id || inst.symbol}`,
      accountId,
      accountName,
      symbol: underlyingSymbol(inst),
      optionSymbol: inst.symbol || null,
      qty,
      units,
      side,
      avgCost,
      price,
      openPnl,
      marketValue,
      type: 'option',
      option: {
        strike,
        expiry: inst.expiration_date || null,
        right,
      },
    };
  }

  if (STOCK_LIKE.has(inst.kind)) {
    const sym = underlyingSymbol(inst);
    if (!sym) return null;
    return {
      id: `${accountId || 'acct'}|${inst.id || sym}`,
      accountId,
      accountName,
      symbol: sym,
      optionSymbol: null,
      qty,
      units,
      side,
      avgCost,
      price,
      openPnl,
      marketValue,
      type: 'stock',
      option: null,
    };
  }
  return null;
}

/** @param {unknown} raw — SnapTrade ISO or "YYYY-MM-DD HH:MM:SS.ffffff+00:00" */
export function parseSnapTradeSyncTimestamp(raw) {
  if (raw == null || raw === '') return null;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  const s = String(raw).trim();
  let t = Date.parse(s);
  if (Number.isFinite(t)) return t;
  t = Date.parse(s.replace(/^(\d{4}-\d{2}-\d{2}) /, '$1T'));
  return Number.isFinite(t) ? t : null;
}

/**
 * Normalize investment-account sync timestamps for positions / holdings.
 * List-accounts returns `sync_status.positions` (string); account details may use `sync_status.holdings`.
 */
export function normalizeAccountHoldingsSync(syncStatus) {
  if (!syncStatus) return null;
  if (typeof syncStatus !== 'object') {
    const ms = parseSnapTradeSyncTimestamp(syncStatus);
    return ms != null ? { lastSuccessfulSyncMs: ms, syncInProgress: false, source: 'scalar' } : null;
  }
  const holdings = syncStatus.holdings;
  if (holdings && typeof holdings === 'object') {
    return {
      source: 'holdings',
      lastSuccessfulSyncMs: parseSnapTradeSyncTimestamp(holdings.last_successful_sync),
      initialSyncCompleted: holdings.initial_sync_completed,
      holdingsUnavailable: !!holdings.holdings_unavailable,
      syncInProgress: !!(holdings.sync_in_progress || holdings.syncInProgress),
    };
  }
  const positionsMs = parseSnapTradeSyncTimestamp(syncStatus.positions);
  const balancesMs = parseSnapTradeSyncTimestamp(syncStatus.balances);
  return {
    source: 'positions',
    lastSuccessfulSyncMs: positionsMs ?? balancesMs,
    positionsSyncMs: positionsMs,
    balancesSyncMs: balancesMs,
    initialSyncCompleted: syncStatus.transactions?.initial_sync_completed,
    syncInProgress: false,
  };
}

export function normalizeAccountsResponse(data) {
  const results = (data && data.results) || (Array.isArray(data) ? data : []);
  const accounts = [];
  for (const row of results) {
    if (!row || row.kind !== 'investment') continue;
    const cat = row.account_category;
    if (cat && cat !== 'INVESTMENT') continue;
    accounts.push({
      id: row.id,
      name: row.name,
      number: row.number,
      institution_name: row.institution_name,
      status: row.status,
      brokerage_authorization: row.brokerage_authorization,
      sync: normalizeAccountHoldingsSync(row.sync_status),
      is_paper: !!row.is_paper,
    });
  }
  return accounts;
}

export function mergeNormalizedHoldings(accountPositionsList) {
  const out = [];
  for (const { account, positions } of accountPositionsList) {
    const results = (positions && positions.results) || [];
    for (const p of results) {
      const norm = normalizeSnapTradePosition(p, account);
      if (norm) out.push(norm);
    }
  }
  return out;
}

export function daysToExpiry(isoDate, now = new Date()) {
  if (!isoDate) return null;
  const exp = new Date(isoDate + 'T16:00:00Z');
  if (Number.isNaN(exp.getTime())) return null;
  return Math.ceil((exp.getTime() - now.getTime()) / 86400000);
}