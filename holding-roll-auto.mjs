/**
 * Proactive roll-window alerts for held MSL / SL groups (cron + holdings UI).
 */

import { isMrStale } from './mr-4h-schedule.mjs';
import { computeMslRollVerdict } from './msl-roll-verdict.mjs';
import { applyHoldingGroupOverrides } from './holding-groups.mjs';

const ROLL_STRATEGIES = new Set(['MSL', 'SL']);

export function holdingRollGroupKey(group) {
  if (group?.manual && group?.id) return `manual|${group.id}`;
  if (group?.autoGroupKey) return `auto|${group.autoGroupKey}`;
  const legPart = (group?.legs || [])
    .map((l) => `${l.id || ''}:${l.units}`)
    .sort()
    .join(',');
  return [
    group?.strategy || '',
    String(group?.symbol || '').toUpperCase(),
    group?.expiry || '',
    group?.accountId || '',
    legPart,
  ].join('|');
}

export function buyDivConfirmedFromMrRecord(mrRec) {
  if (!mrRec || !mrRec.signal) return false;
  const s = String(mrRec.signal).toLowerCase();
  return s.includes('buy') && s.includes('div');
}

/** @param {object|null} mrRec */
export function rollWindowOpenFromMr(mrRec, buyDivConfirmed, nowMs = Date.now()) {
  if (!mrRec || isMrStale(mrRec, nowMs)) {
    return { open: false, stale: true, hasMR: false };
  }
  const mrVal = mrRec.value != null ? Number(mrRec.value) : null;
  const hasMR = mrVal != null && Number.isFinite(mrVal);
  const mrDeep = hasMR && mrVal <= -2;
  const buyDiv = !!buyDivConfirmed;
  const open = mrDeep || buyDiv;
  return {
    open,
    stale: false,
    hasMR,
    mrDeep,
    mrVal: hasMR ? mrVal : null,
    buyDivConfirmed: buyDiv,
    barKey: mrRec.barKey != null ? mrRec.barKey : mrRec.bar_key,
  };
}

export function rollVerdictShouldNotify(verdict) {
  if (!verdict) return false;
  return verdict.kind === 'roll_now' || verdict.kind === 'window_no_price';
}

export function proactiveRollDedupeKey(groupKey, barKey, buyDivOnly) {
  const bk = barKey != null && barKey !== '' ? String(barKey) : (buyDivOnly ? 'buydiv' : 'open');
  return `${groupKey}|${bk}`;
}

export function formatProactiveRollAlertMessage(group, state, opts = {}) {
  const sym = String(group?.symbol || '').toUpperCase();
  const strat = group?.strategy || 'MSL';
  let detail = '';
  if (state.buyDivConfirmed && !state.mrDeep) {
    detail = 'buy divergence at support';
  } else if (opts.atSupport && state.mrVal != null) {
    detail = `MR ${state.mrVal.toFixed(1)} at support`;
  } else if (state.mrVal != null) {
    detail = `MR ${state.mrVal.toFixed(1)}`;
  } else {
    detail = 'roll timing';
  }
  const verdictHint = opts.verdictKind === 'roll_now'
    ? ' Cheapest roll passes Laura\'s pricing rules.'
    : '';
  return `${sym} ${strat}: roll window open (${detail}). Open Plan a roll to see the cheapest roll.${verdictHint}`;
}

/**
 * @param {object} input
 * @returns {{ fire: boolean, dedupeKey?: string, message?: string }}
 */
export function planProactiveRollNotification(input) {
  const group = input.group;
  if (!group || !ROLL_STRATEGIES.has(group.strategy)) return { fire: false };
  const sym = String(group.symbol || '').toUpperCase();
  const mrRec = input.mrMap && input.mrMap[sym];
  const buyDiv = input.buyDivConfirmed != null
    ? !!input.buyDivConfirmed
    : buyDivConfirmedFromMrRecord(mrRec);
  const window = rollWindowOpenFromMr(mrRec, buyDiv, input.nowMs);
  if (window.stale || !window.open) return { fire: false };

  const verdict = input.verdict || null;
  if (verdict && verdict.kind === 'wait') return { fire: false };

  const notify = rollVerdictShouldNotify(verdict) || window.open;
  if (!notify) return { fire: false };

  const groupKey = holdingRollGroupKey(group);
  const dedupeKey = proactiveRollDedupeKey(groupKey, window.barKey, window.buyDivConfirmed && !window.mrDeep);
  if (input.dedupeKeys && input.dedupeKeys.has(dedupeKey)) return { fire: false, dedupeKey };

  const message = formatProactiveRollAlertMessage(group, window, {
    atSupport: !!input.atSupport,
    verdictKind: verdict && verdict.kind,
  });
  return { fire: true, dedupeKey, message, groupKey };
}

export function collectRollStrategyGroups(holdings, overrides) {
  const merged = applyHoldingGroupOverrides(holdings || [], overrides || {});
  return (merged.groups || []).filter((g) => ROLL_STRATEGIES.has(g.strategy));
}

export function proactiveRollWindowUi(open) {
  return {
    badgeHtml: open
      ? '<span class="holdings-roll-window-badge">Roll window open</span>'
      : '',
    planRollPrimary: !!open,
  };
}

export function proactiveRollSystemAlertId(userId) {
  return `sys-roll-${userId}`;
}

/**
 * @param {object} db - D1
 * @param {string} userId
 * @param {object} ctx - { holdings, overrides, mrMap, nowMs? }
 */
export async function fireProactiveRollEventsForUser(db, userId, ctx) {
  const groups = collectRollStrategyGroups(ctx.holdings, ctx.overrides);
  const dedupeRows = await db.prepare(
    'SELECT dedupe_key FROM holding_roll_notify_dedupe WHERE user_id = ?',
  ).bind(userId).all();
  const dedupeKeys = new Set(((dedupeRows && dedupeRows.results) || []).map((r) => r.dedupe_key));
  const alertId = proactiveRollSystemAlertId(userId);
  const now = ctx.nowMs != null ? ctx.nowMs : Date.now();
  await ensureProactiveRollSystemAlert(db, userId, alertId, now);
  const fired = [];
  for (const group of groups) {
    const plan = planProactiveRollNotification({
      group,
      mrMap: ctx.mrMap,
      dedupeKeys,
      nowMs: now,
      atSupport: false,
    });
    if (!plan.fire || !plan.dedupeKey) continue;
    await db.prepare(
      'INSERT INTO holding_roll_notify_dedupe (user_id, dedupe_key, fired_at) VALUES (?, ?, ?)',
    ).bind(userId, plan.dedupeKey, now).run();
    const evId = crypto.randomUUID();
    await db.prepare(
      'INSERT INTO holding_alert_events (id, user_id, alert_id, message, created_at, read_at) VALUES (?, ?, ?, ?, ?, NULL)',
    ).bind(evId, userId, alertId, plan.message, now).run();
    dedupeKeys.add(plan.dedupeKey);
    fired.push(plan);
  }
  return fired;
}

export async function ensureProactiveRollSystemAlert(db, userId, alertId, now) {
  const row = await db.prepare('SELECT id FROM holding_alerts WHERE id = ?').bind(alertId).first();
  if (row) return;
  const t = now != null ? now : Date.now();
  await db.prepare(
    `INSERT INTO holding_alerts (id, user_id, type, symbol, position_id, params, armed, created_at, updated_at)
     VALUES (?, ?, 'mr_minus_2', '*', NULL, '{}', 0, ?, ?)`,
  ).bind(alertId, userId, t, t).run();
}

export function computeRollVerdictForGroup(group, ctx) {
  if (!group || !ROLL_STRATEGIES.has(group.strategy)) return null;
  const sym = String(group.symbol || '').toUpperCase();
  const mrRec = ctx.mrMap && ctx.mrMap[sym];
  const mr = mrRec && mrRec.value != null ? Number(mrRec.value) : null;
  const hasMR = mr != null && Number.isFinite(mr);
  const isSl = group.strategy === 'SL';
  const callStrike = ctx.callStrike;
  const putStrike = ctx.putStrike;
  return computeMslRollVerdict({
    ticker: sym,
    isSlRoll: isSl,
    hasMR,
    mr,
    buyDivConfirmed: ctx.buyDivConfirmed,
    confluence: ctx.confluence,
    callStrike,
    putStrike,
    bestCall: ctx.bestCall,
    bestPut: ctx.bestPut,
  });
}