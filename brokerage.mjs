/**
 * SnapTrade brokerage + holding-alerts HTTP handlers and cron.
 */

import { snapTradeEnabled, snapTradeRequest } from './snaptrade.mjs';
import {
  normalizeAccountsResponse,
  mergeNormalizedHoldings,
} from './snaptrade-holdings.mjs';
import {
  validateHoldingAlertInput,
  evaluateHoldingAlert,
  alertSummaryLabel,
} from './holding-alerts.mjs';
import { purgeRetiredAutoHoldingAlertsDb } from './holding-alerts-retired.mjs';
import {
  normalizeOverridesPayload,
  repairManualGroupOverrides,
  validateManualGroupEntry,
} from './holding-groups.mjs';
import { fireProactiveRollEventsForUser } from './holding-roll-auto.mjs';
import {
  accountsHoldingsSyncSnapshot,
  holdingsCacheTtlMs,
  MANUAL_REFRESH_COOLDOWN_MS,
  waitForHoldingsSyncAfterRefresh,
} from './brokerage-holdings-sync.mjs';

export async function ensureBrokerageSchema(db) {
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS snaptrade_users (
      user_id TEXT PRIMARY KEY,
      st_user_id TEXT NOT NULL,
      st_user_secret TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )`
  ).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS brokerage_holdings_cache (
      user_id TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      refreshed_at INTEGER NOT NULL,
      last_manual_refresh_at INTEGER,
      sync_pending INTEGER DEFAULT 0,
      broker_synced_at INTEGER
    )`
  ).run();
  try {
    await db.prepare('ALTER TABLE brokerage_holdings_cache ADD COLUMN sync_pending INTEGER DEFAULT 0').run();
  } catch { /* exists */ }
  try {
    await db.prepare('ALTER TABLE brokerage_holdings_cache ADD COLUMN broker_synced_at INTEGER').run();
  } catch { /* exists */ }
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS holding_alerts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      type TEXT NOT NULL,
      symbol TEXT NOT NULL,
      position_id TEXT,
      params TEXT NOT NULL,
      armed INTEGER NOT NULL DEFAULT 1,
      last_triggered_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )`
  ).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS holding_alert_events (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      alert_id TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      read_at INTEGER
    )`
  ).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS holding_group_overrides (
      user_id TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    )`
  ).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS holding_roll_notify_dedupe (
      user_id TEXT NOT NULL,
      dedupe_key TEXT NOT NULL,
      fired_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, dedupe_key)
    )`
  ).run();
}

export function jsonBrokerage(data, status, cors) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { ...cors, 'Content-Type': 'application/json' },
  });
}

export async function handleBrokerageStatus(env, cors) {
  const enabled = snapTradeEnabled(env);
  return jsonBrokerage({ enabled }, 200, cors);
}

async function getSnapTradeUser(env, oepUserId) {
  await ensureBrokerageSchema(env.DB);
  return env.DB.prepare(
    'SELECT st_user_id, st_user_secret FROM snaptrade_users WHERE user_id = ?'
  ).bind(oepUserId).first();
}

async function ensureSnapTradeUser(env, oepUserId) {
  let row = await getSnapTradeUser(env, oepUserId);
  if (row) return row;
  const stUserId = 'oep-' + oepUserId;
  const reg = await snapTradeRequest({
    env,
    method: 'POST',
    path: '/snapTrade/registerUser',
    body: { userId: stUserId },
  });
  if (!reg.ok || !reg.data || !reg.data.userSecret) {
    throw new Error((reg.data && reg.data.detail) || 'SnapTrade registration failed');
  }
  const now = Date.now();
  await env.DB.prepare(
    'INSERT INTO snaptrade_users (user_id, st_user_id, st_user_secret, created_at) VALUES (?, ?, ?, ?)'
  ).bind(oepUserId, reg.data.userId || stUserId, reg.data.userSecret, now).run();
  return { st_user_id: reg.data.userId || stUserId, st_user_secret: reg.data.userSecret };
}

export async function handleBrokerageConnect(req, env, auth, cors, safeReturnUrlFn) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  let body = {};
  try { body = await req.json(); } catch { body = {}; }
  const stUser = await ensureSnapTradeUser(env, auth.user.id);
  const redirect = safeReturnUrlFn(body.returnUrl, env);
  const login = await snapTradeRequest({
    env,
    method: 'POST',
    path: '/snapTrade/login',
    userId: stUser.st_user_id,
    userSecret: stUser.st_user_secret,
    body: {
      connectionType: 'read',
      customRedirect: redirect,
      immediateRedirect: true,
    },
  });
  if (!login.ok || !login.data || !login.data.redirectURI) {
    return jsonBrokerage({ error: (login.data && login.data.detail) || 'Could not open connection portal' }, 502, cors);
  }
  return jsonBrokerage({ redirectURI: login.data.redirectURI, sessionId: login.data.sessionId || null }, 200, cors);
}

export async function handleBrokerageAccounts(env, auth, cors) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  const stUser = await getSnapTradeUser(env, auth.user.id);
  if (!stUser) return jsonBrokerage({ connected: false, accounts: [] }, 200, cors);
  const res = await snapTradeRequest({
    env,
    method: 'GET',
    path: '/accounts/all',
    userId: stUser.st_user_id,
    userSecret: stUser.st_user_secret,
  });
  if (!res.ok) {
    return jsonBrokerage({ error: (res.data && res.data.detail) || 'Could not load accounts' }, 502, cors);
  }
  return jsonBrokerage({ connected: true, accounts: normalizeAccountsResponse(res.data) }, 200, cors);
}

async function fetchAllHoldingsFromSnapTrade(env, stUser, accounts) {
  const accountPositionsList = [];
  for (const account of accounts) {
    const res = await snapTradeRequest({
      env,
      method: 'GET',
      path: `/accounts/${account.id}/positions/all`,
      userId: stUser.st_user_id,
      userSecret: stUser.st_user_secret,
    });
    if (res.ok) accountPositionsList.push({ account, positions: res.data });
  }
  return mergeNormalizedHoldings(accountPositionsList);
}

async function loadSnapTradeAccounts(env, stUser) {
  const acctRes = await snapTradeRequest({
    env,
    method: 'GET',
    path: '/accounts/all',
    userId: stUser.st_user_id,
    userSecret: stUser.st_user_secret,
  });
  if (!acctRes.ok) {
    throw new Error((acctRes.data && acctRes.data.detail) || 'Could not load accounts');
  }
  return normalizeAccountsResponse(acctRes.data);
}

async function triggerSnapTradeHoldingsRefresh(env, stUser, accounts) {
  for (const acct of accounts) {
    if (!acct.brokerage_authorization) continue;
    await snapTradeRequest({
      env,
      method: 'POST',
      path: `/authorizations/${acct.brokerage_authorization}/refresh`,
      userId: stUser.st_user_id,
      userSecret: stUser.st_user_secret,
    }).catch(() => null);
  }
}

export async function handleBrokerageHoldings(req, env, auth, cors) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  const url = new URL(req.url);
  const forceRefresh = url.searchParams.get('refresh') === '1';
  const stUser = await getSnapTradeUser(env, auth.user.id);
  if (!stUser) return jsonBrokerage({ holdings: [], refreshed_at: null }, 200, cors);

  const cacheRow = await env.DB.prepare(
    'SELECT data, refreshed_at, last_manual_refresh_at, sync_pending, broker_synced_at FROM brokerage_holdings_cache WHERE user_id = ?'
  ).bind(auth.user.id).first();

  const now = Date.now();
  let manualBlocked = false;
  if (forceRefresh) {
    const lastManual = cacheRow && cacheRow.last_manual_refresh_at ? Number(cacheRow.last_manual_refresh_at) : 0;
    if (now - lastManual < MANUAL_REFRESH_COOLDOWN_MS) {
      manualBlocked = true;
    }
  }

  const syncPendingCached = !!(cacheRow && cacheRow.sync_pending);
  const cacheTtl = holdingsCacheTtlMs(new Date(now), syncPendingCached);
  const cacheFresh = cacheRow && (now - Number(cacheRow.refreshed_at) < cacheTtl);
  if (!forceRefresh && cacheFresh && cacheRow.data) {
    try {
      const holdings = JSON.parse(cacheRow.data);
      return jsonBrokerage({
        holdings,
        refreshed_at: cacheRow.refreshed_at,
        broker_synced_at: cacheRow.broker_synced_at || null,
        cached: true,
        syncPending: syncPendingCached,
      }, 200, cors);
    } catch { /* refetch */ }
  }

  if (forceRefresh && manualBlocked && cacheRow && cacheRow.data) {
    try {
      const holdings = JSON.parse(cacheRow.data);
      return jsonBrokerage({
        holdings,
        refreshed_at: cacheRow.refreshed_at,
        broker_synced_at: cacheRow.broker_synced_at || null,
        cached: true,
        refreshRateLimited: true,
        retryAfterMs: MANUAL_REFRESH_COOLDOWN_MS - (now - Number(cacheRow.last_manual_refresh_at)),
      }, 200, cors);
    } catch { /* continue */ }
  }

  let accounts;
  try {
    accounts = await loadSnapTradeAccounts(env, stUser);
  } catch (e) {
    return jsonBrokerage({ error: e.message || 'Could not refresh holdings' }, 502, cors);
  }

  let syncPending = false;
  if (forceRefresh && !manualBlocked) {
    const waitResult = await waitForHoldingsSyncAfterRefresh({
      loadAccounts: () => loadSnapTradeAccounts(env, stUser),
      triggerRefresh: (accts) => triggerSnapTradeHoldingsRefresh(env, stUser, accts),
    });
    accounts = waitResult.accounts;
    if (!waitResult.completed) syncPending = true;
  }

  const holdings = await fetchAllHoldingsFromSnapTrade(env, stUser, accounts);
  const refreshedAt = now;
  const syncSnap = accountsHoldingsSyncSnapshot(accounts);
  const brokerSyncedAt = syncSnap.latestSyncMs;
  const dataText = JSON.stringify(holdings);
  const manualAt = (forceRefresh && !manualBlocked) ? now : (cacheRow && cacheRow.last_manual_refresh_at) || null;
  const syncPendingFlag = syncPending ? 1 : 0;
  await env.DB.prepare(
    `INSERT INTO brokerage_holdings_cache (user_id, data, refreshed_at, last_manual_refresh_at, sync_pending, broker_synced_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET
       data = excluded.data,
       refreshed_at = excluded.refreshed_at,
       last_manual_refresh_at = COALESCE(excluded.last_manual_refresh_at, brokerage_holdings_cache.last_manual_refresh_at),
       sync_pending = excluded.sync_pending,
       broker_synced_at = excluded.broker_synced_at`
  ).bind(auth.user.id, dataText, refreshedAt, manualAt, syncPendingFlag, brokerSyncedAt).run();

  return jsonBrokerage({
    holdings,
    refreshed_at: refreshedAt,
    broker_synced_at: brokerSyncedAt,
    cached: false,
    syncPending,
  }, 200, cors);
}

export async function handleBrokerageDisconnect(env, auth, cors) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  const stUser = await getSnapTradeUser(env, auth.user.id);
  if (stUser) {
    await snapTradeRequest({
      env,
      method: 'DELETE',
      path: '/snapTrade/deleteUser',
      userId: stUser.st_user_id,
      userSecret: stUser.st_user_secret,
    }).catch(() => null);
  }
  await env.DB.prepare('DELETE FROM snaptrade_users WHERE user_id = ?').bind(auth.user.id).run();
  await env.DB.prepare('DELETE FROM brokerage_holdings_cache WHERE user_id = ?').bind(auth.user.id).run();
  await env.DB.prepare('DELETE FROM holding_group_overrides WHERE user_id = ?').bind(auth.user.id).run();
  return jsonBrokerage({ ok: true }, 200, cors);
}

async function loadHoldingGroupOverridesRow(db, userId) {
  await ensureBrokerageSchema(db);
  return db.prepare(
    'SELECT data, updated_at FROM holding_group_overrides WHERE user_id = ?'
  ).bind(userId).first();
}

export async function handleHoldingGroupsList(env, auth, cors) {
  await ensureBrokerageSchema(env.DB);
  const row = await loadHoldingGroupOverridesRow(env.DB, auth.user.id);
  if (!row || !row.data) {
    return jsonBrokerage({ overrides: normalizeOverridesPayload(null), updated_at: null }, 200, cors);
  }
  let parsed = {};
  try { parsed = JSON.parse(row.data); } catch { parsed = {}; }
  const cacheRow = await env.DB.prepare(
    'SELECT data FROM brokerage_holdings_cache WHERE user_id = ?'
  ).bind(auth.user.id).first();
  let holdings = [];
  if (cacheRow && cacheRow.data) {
    try { holdings = JSON.parse(cacheRow.data); } catch { holdings = []; }
  }
  const before = normalizeOverridesPayload(parsed);
  const repaired = repairManualGroupOverrides(parsed, holdings);
  const changed = JSON.stringify(before) !== JSON.stringify(normalizeOverridesPayload(repaired));
  if (changed) {
    const now = Date.now();
    const dataText = JSON.stringify(repaired);
    await env.DB.prepare(
      `INSERT INTO holding_group_overrides (user_id, data, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`
    ).bind(auth.user.id, dataText, now).run();
    return jsonBrokerage({ overrides: repaired, updated_at: now, repaired: true }, 200, cors);
  }
  return jsonBrokerage({
    overrides: repaired,
    updated_at: row.updated_at,
  }, 200, cors);
}

export async function handleHoldingGroupsSave(req, env, auth, cors) {
  let body = {};
  try { body = await req.json(); } catch { return jsonBrokerage({ error: 'JSON body required' }, 400, cors); }
  let overrides = normalizeOverridesPayload(body.overrides || body);
  const cacheRow = await env.DB.prepare(
    'SELECT data FROM brokerage_holdings_cache WHERE user_id = ?'
  ).bind(auth.user.id).first();
  let holdings = [];
  if (cacheRow && cacheRow.data) {
    try { holdings = JSON.parse(cacheRow.data); } catch { holdings = []; }
  }
  const holdingsMap = new Map();
  for (const h of holdings) {
    if (h && h.id) holdingsMap.set(h.id, h);
  }
  overrides = repairManualGroupOverrides(overrides, holdings);
  for (const g of overrides.manualGroups) {
    const v = validateManualGroupEntry(g, holdingsMap);
    if (!v.ok) return jsonBrokerage({ error: v.error, groupId: g.id }, 400, cors);
  }
  const now = Date.now();
  const dataText = JSON.stringify(overrides);
  await ensureBrokerageSchema(env.DB);
  await env.DB.prepare(
    `INSERT INTO holding_group_overrides (user_id, data, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`
  ).bind(auth.user.id, dataText, now).run();
  return jsonBrokerage({ ok: true, overrides, updated_at: now }, 200, cors);
}

export async function handleHoldingGroupsDelete(env, auth, cors) {
  await ensureBrokerageSchema(env.DB);
  await env.DB.prepare('DELETE FROM holding_group_overrides WHERE user_id = ?').bind(auth.user.id).run();
  return jsonBrokerage({ ok: true }, 200, cors);
}

function parseAlertRow(row) {
  let params = {};
  try { params = JSON.parse(row.params || '{}'); } catch { params = {}; }
  return {
    id: row.id,
    type: row.type,
    symbol: row.symbol,
    positionId: row.position_id,
    params,
    armed: row.armed !== 0,
    lastTriggeredAt: row.last_triggered_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    label: alertSummaryLabel({ type: row.type, symbol: row.symbol, params }),
  };
}

export async function handleHoldingAlertsList(env, auth, cors) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ alerts: [], events: [] }, 200, cors);
  await ensureBrokerageSchema(env.DB);
  await purgeRetiredAutoHoldingAlertsDb(env.DB, auth.user.id);
  const rows = await env.DB.prepare(
    'SELECT * FROM holding_alerts WHERE user_id = ? ORDER BY created_at DESC'
  ).bind(auth.user.id).all();
  const alerts = ((rows && rows.results) || []).map(parseAlertRow);
  const ev = await env.DB.prepare(
    'SELECT id, alert_id, message, created_at, read_at FROM holding_alert_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 50'
  ).bind(auth.user.id).all();
  return jsonBrokerage({ alerts, events: (ev && ev.results) || [] }, 200, cors);
}

export async function handleHoldingAlertsCreate(req, env, auth, cors) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  let body = {};
  try { body = await req.json(); } catch { return jsonBrokerage({ error: 'JSON body required' }, 400, cors); }
  const val = validateHoldingAlertInput(body);
  if (!val.ok) return jsonBrokerage({ error: val.error }, 400, cors);
  await ensureBrokerageSchema(env.DB);
  const id = crypto.randomUUID();
  const now = Date.now();
  const a = val.alert;
  await env.DB.prepare(
    `INSERT INTO holding_alerts (id, user_id, type, symbol, position_id, params, armed, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`
  ).bind(id, auth.user.id, a.type, a.symbol, a.positionId, JSON.stringify(a.params), now, now).run();
  return jsonBrokerage({ ok: true, id, alert: parseAlertRow({
    id, user_id: auth.user.id, type: a.type, symbol: a.symbol, position_id: a.positionId,
    params: JSON.stringify(a.params), armed: 1, last_triggered_at: null, created_at: now, updated_at: now,
  }) }, 201, cors);
}

export async function handleHoldingAlertsUpdate(req, env, auth, cors, alertId) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  let body = {};
  try { body = await req.json(); } catch { return jsonBrokerage({ error: 'JSON body required' }, 400, cors); }
  await ensureBrokerageSchema(env.DB);
  const row = await env.DB.prepare(
    'SELECT * FROM holding_alerts WHERE id = ? AND user_id = ?'
  ).bind(alertId, auth.user.id).first();
  if (!row) return jsonBrokerage({ error: 'Not found' }, 404, cors);
  const merged = {
    type: body.type || row.type,
    symbol: body.symbol || row.symbol,
    positionId: body.positionId !== undefined ? body.positionId : row.position_id,
    params: body.params || JSON.parse(row.params || '{}'),
  };
  const val = validateHoldingAlertInput(merged);
  if (!val.ok) return jsonBrokerage({ error: val.error }, 400, cors);
  const now = Date.now();
  const armed = body.rearm === true ? 1 : (body.armed === false ? 0 : row.armed);
  const a = val.alert;
  await env.DB.prepare(
    `UPDATE holding_alerts SET type = ?, symbol = ?, position_id = ?, params = ?, armed = ?, updated_at = ? WHERE id = ? AND user_id = ?`
  ).bind(a.type, a.symbol, a.positionId, JSON.stringify(a.params), armed, now, alertId, auth.user.id).run();
  const updated = await env.DB.prepare('SELECT * FROM holding_alerts WHERE id = ?').bind(alertId).first();
  return jsonBrokerage({ ok: true, alert: parseAlertRow(updated) }, 200, cors);
}

export async function handleHoldingAlertsDelete(env, auth, cors, alertId) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  await ensureBrokerageSchema(env.DB);
  await env.DB.prepare('DELETE FROM holding_alerts WHERE id = ? AND user_id = ?').bind(alertId, auth.user.id).run();
  return jsonBrokerage({ ok: true }, 200, cors);
}

export async function handleHoldingAlertEventsMarkRead(req, env, auth, cors) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ error: 'Brokerage integration is not enabled' }, 404, cors);
  let body = {};
  try { body = await req.json(); } catch { body = {}; }
  const now = Date.now();
  if (body.all) {
    await env.DB.prepare(
      'UPDATE holding_alert_events SET read_at = ? WHERE user_id = ? AND read_at IS NULL'
    ).bind(now, auth.user.id).run();
  } else if (body.id) {
    await env.DB.prepare(
      'UPDATE holding_alert_events SET read_at = ? WHERE id = ? AND user_id = ?'
    ).bind(now, body.id, auth.user.id).run();
  }
  return jsonBrokerage({ ok: true }, 200, cors);
}

/**
 * Cron: evaluate holding alerts for all users (market hours only).
 * @param {object} deps - { isOptionsMarketHoursCT, loadQuote, loadMrMap, initDB }
 */
export async function runHoldingAlertCron(env, deps) {
  if (!snapTradeEnabled(env)) return;
  if (!deps.isOptionsMarketHoursCT()) return;
  await deps.initDB(env.DB);
  await ensureBrokerageSchema(env.DB);
  await purgeRetiredAutoHoldingAlertsDb(env.DB);

  const alertRows = await env.DB.prepare(
    'SELECT * FROM holding_alerts WHERE armed = 1'
  ).all();
  const alerts = (alertRows && alertRows.results) || [];
  if (!alerts.length) return;

  const byUser = new Map();
  for (const row of alerts) {
    if (!byUser.has(row.user_id)) byUser.set(row.user_id, []);
    byUser.get(row.user_id).push(row);
  }

  for (const [userId, userAlerts] of byUser) {
    const cacheRow = await env.DB.prepare(
      'SELECT data FROM brokerage_holdings_cache WHERE user_id = ?'
    ).bind(userId).first();
    let holdings = [];
    if (cacheRow && cacheRow.data) {
      try { holdings = JSON.parse(cacheRow.data); } catch { holdings = []; }
    }
    const holdingsByPositionId = {};
    const symbols = new Set();
    for (const h of holdings) {
      if (h.id) holdingsByPositionId[h.id] = h;
      if (h.symbol) symbols.add(h.symbol);
    }
    for (const row of userAlerts) symbols.add(String(row.symbol).toUpperCase());

    const quotes = {};
    for (const sym of symbols) {
      try {
        const q = await deps.loadQuote(sym, env, { light: true });
        const price = q && (q.price ?? q.last);
        if (price != null && Number.isFinite(Number(price))) quotes[sym] = Number(price);
      } catch { /* skip */ }
    }
    const mrMap = await deps.loadMrMap(env, userId);

    for (const row of userAlerts) {
      const alert = {
        ...row,
        params: (() => { try { return JSON.parse(row.params); } catch { return {}; } })(),
        armed: row.armed,
      };
      const msg = evaluateHoldingAlert(alert, { quotes, mrMap, holdingsByPositionId });
      if (!msg) continue;
      const now = Date.now();
      const evId = crypto.randomUUID();
      await env.DB.prepare(
        'INSERT INTO holding_alert_events (id, user_id, alert_id, message, created_at, read_at) VALUES (?, ?, ?, ?, ?, NULL)'
      ).bind(evId, userId, row.id, msg, now).run();
      await env.DB.prepare(
        'UPDATE holding_alerts SET armed = 0, last_triggered_at = ?, updated_at = ? WHERE id = ?'
      ).bind(now, now, row.id).run();
    }

    let overrides = {};
    try {
      const ovRow = await env.DB.prepare(
        'SELECT data FROM holding_group_overrides WHERE user_id = ?',
      ).bind(userId).first();
      if (ovRow && ovRow.data) overrides = JSON.parse(ovRow.data);
    } catch { /* ignore */ }
    try {
      await fireProactiveRollEventsForUser(env.DB, userId, {
        holdings,
        overrides,
        mrMap,
        nowMs: Date.now(),
      });
    } catch (e) {
      console.error('proactive roll cron:', e && e.message ? e.message : e);
    }
  }
}

export async function handleHoldingRollEvaluate(env, auth, cors, deps) {
  if (!snapTradeEnabled(env)) return jsonBrokerage({ ok: true, fired: 0 }, 200, cors);
  if (!deps.isOptionsMarketHoursCT()) {
    return jsonBrokerage({ ok: true, fired: 0, skipped: 'outside_market_hours' }, 200, cors);
  }
  await deps.initDB(env.DB);
  await ensureBrokerageSchema(env.DB);
  const userId = auth.user.id;
  const cacheRow = await env.DB.prepare(
    'SELECT data FROM brokerage_holdings_cache WHERE user_id = ?',
  ).bind(userId).first();
  let holdings = [];
  if (cacheRow && cacheRow.data) {
    try { holdings = JSON.parse(cacheRow.data); } catch { holdings = []; }
  }
  let overrides = {};
  try {
    const ovRow = await env.DB.prepare(
      'SELECT data FROM holding_group_overrides WHERE user_id = ?',
    ).bind(userId).first();
    if (ovRow && ovRow.data) overrides = JSON.parse(ovRow.data);
  } catch { /* ignore */ }
  const mrMap = await deps.loadMrMap(env, userId);
  const fired = await fireProactiveRollEventsForUser(env.DB, userId, {
    holdings,
    overrides,
    mrMap,
    nowMs: Date.now(),
  });
  return jsonBrokerage({ ok: true, fired: fired.length }, 200, cors);
}