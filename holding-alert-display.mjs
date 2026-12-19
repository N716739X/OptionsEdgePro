/**
 * Match holding alerts to grouped trades and format plain-English status for the My Holdings UI.
 */

import { alertSummaryLabel, evaluateHoldingAlert } from './holding-alerts.mjs';
import { isRetiredAutoHoldingAlert } from './holding-alerts-retired.mjs';
import { daysToExpiry } from './snaptrade-holdings.mjs';
import { holdingAlertFingerprint, lauraHoldingAlertPresets } from './holding-manage.mjs';

/** From ONBOARDING.md / worker isOptionsMarketHoursCT + typical cron trigger */
export const HOLDING_ALERT_CHECK_SCHEDULE =
  'Alerts are checked every 15 minutes, 8:30 AM–3:00 PM CT on weekdays.';

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function holdingsByPositionIdFromList(holdings) {
  const map = {};
  for (const h of holdings || []) {
    if (h && h.id) map[String(h.id)] = h;
  }
  return map;
}

export function groupLegPositionIds(group) {
  const ids = new Set();
  for (const leg of group?.legs || []) {
    const id = leg.id || leg.position?.id;
    if (id) ids.add(String(id));
  }
  return ids;
}

export function isAlertActive(alert) {
  if (!alert || isRetiredAutoHoldingAlert(alert)) return false;
  return alert.armed !== false && alert.armed !== 0;
}

/**
 * Alerts on any leg of the group or on the underlying symbol (positionId null).
 */
export function alertMatchesGroup(alert, group) {
  if (!alert || !group) return false;
  const sym = String(group.symbol || '').toUpperCase();
  const alertSym = String(alert.symbol || '').toUpperCase();
  if (alertSym !== sym) return false;
  const pid = alert.positionId != null && alert.positionId !== ''
    ? String(alert.positionId)
    : null;
  if (!pid) return true;
  return groupLegPositionIds(group).has(pid);
}

export function alertMatchesPosition(alert, position) {
  if (!alert || !position) return false;
  const sym = String(position.symbol || '').toUpperCase();
  const alertSym = String(alert.symbol || '').toUpperCase();
  if (alertSym !== sym) return false;
  const pid = alert.positionId != null && alert.positionId !== ''
    ? String(alert.positionId)
    : null;
  const posId = position.id != null ? String(position.id) : null;
  if (!pid || !posId) return false;
  return pid === posId;
}

export function alertsForGroup(group, allAlerts) {
  return (allAlerts || []).filter((a) => alertMatchesGroup(a, group));
}

export function alertsForPosition(position, allAlerts) {
  return (allAlerts || []).filter((a) => alertMatchesPosition(a, position));
}

export function countActiveAlertsForGroup(group, allAlerts) {
  return alertsForGroup(group, allAlerts).filter(isAlertActive).length;
}

export function countActiveAlertsForPosition(position, allAlerts) {
  return alertsForPosition(position, allAlerts).filter(isAlertActive).length;
}

function mrValueForSymbol(mrMap, sym) {
  const row = mrMap && mrMap[sym];
  if (row == null) return null;
  if (typeof row === 'number') return row;
  if (row.value != null) return num(row.value);
  return null;
}

/**
 * Classify Laura vs app safety using Laura preset fingerprints when possible.
 */
export function classifyAlertSourceTag(alert, group) {
  if (!alert) return 'Safety net (app)';
  if (group) {
    const presets = lauraHoldingAlertPresets(group);
    const fp = holdingAlertFingerprint({
      type: alert.type,
      symbol: alert.symbol,
      positionId: alert.positionId,
      params: alert.params,
    });
    for (const p of presets) {
      if (holdingAlertFingerprint(p.body) === fp) {
        return p.kind === 'laura' ? 'Laura rule' : 'Safety net (app)';
      }
    }
  }
  if (alert.type === 'mr_minus_2' || alert.type === 'mr_plus_2') return 'Laura rule';
  return 'Safety net (app)';
}

/**
 * @param {object} ctx - { quotes: {SYM: number}, mrMap, holdingsByPositionId, now? }
 */
export function formatAlertDistanceText(alert, ctx) {
  if (!alert) return '';
  const sym = String(alert.symbol || '').toUpperCase();
  const quote = ctx?.quotes && ctx.quotes[sym];
  const mrVal = mrValueForSymbol(ctx?.mrMap, sym);
  const p = alert.params && typeof alert.params === 'object' ? alert.params : {};
  const type = alert.type;

  if (type === 'mr_minus_2') {
    const now = mrVal != null ? mrVal.toFixed(2) : '—';
    return `${sym} MR ≤ −2: now ${now}`;
  }
  if (type === 'mr_plus_2') {
    const now = mrVal != null ? `${mrVal > 0 ? '+' : ''}${mrVal.toFixed(2)}` : '—';
    return `${sym} MR ≥ +2: now ${now}`;
  }
  if (type === 'price_above') {
    const thr = num(p.price);
    const now = quote != null ? quote.toFixed(2) : '—';
    return thr != null ? `${sym} above $${thr}: now $${now}` : alertSummaryLabel(alert);
  }
  if (type === 'price_below') {
    const thr = num(p.price);
    const now = quote != null ? quote.toFixed(2) : '—';
    return thr != null ? `${sym} below $${thr}: now $${now}` : alertSummaryLabel(alert);
  }

  const pos = alert.positionId && ctx?.holdingsByPositionId
    ? ctx.holdingsByPositionId[String(alert.positionId)]
    : null;

  if (type === 'option_near_strike_pct' && pos?.type === 'option' && num(pos.units) < 0) {
    const strike = num(pos.option?.strike);
    const pct = num(p.pct);
    if (quote != null && strike != null && pct != null) {
      const distPct = (Math.abs(quote - strike) / strike) * 100;
      const right = pos.option?.right === 'call' ? 'call' : 'put';
      const within = distPct <= pct;
      if (within) {
        return `Short ${right} $${strike} within ${pct}%: ${sym} $${quote.toFixed(2)} is in range`;
      }
      return `Short put $${strike} within ${pct}%: ${sym} $${quote.toFixed(2)} is ${distPct.toFixed(1)}% away`;
    }
  }

  if (type === 'option_dte' && pos?.type === 'option') {
    const dte = daysToExpiry(pos.option?.expiry, ctx?.now);
    const maxDays = num(p.days);
    const dteTxt = dte != null ? dte : '—';
    return maxDays != null ? `≤ ${maxDays} days left: ${dteTxt} days left` : alertSummaryLabel(alert);
  }

  return alertSummaryLabel(alert);
}

export function formatLastCheckedLabel(updatedAt) {
  if (updatedAt == null) return null;
  const ts = Number(updatedAt);
  if (!Number.isFinite(ts)) return null;
  try {
    return `Last checked ${new Date(ts).toLocaleString()}`;
  } catch {
    return null;
  }
}

/**
 * @returns {{ id, label, sourceTag, summary, distanceText, active, triggered, lastCheckedLabel }}
 */
export function enrichAlertRow(alert, ctx, group) {
  const active = isAlertActive(alert);
  const triggered = !active && (alert.lastTriggeredAt != null || alert.lastTriggeredAt === 0);
  const evalMsg = active
    ? evaluateHoldingAlert(
      { ...alert, armed: 1, params: alert.params || {} },
      {
        quotes: ctx?.quotes || {},
        mrMap: ctx?.mrMap || {},
        holdingsByPositionId: ctx?.holdingsByPositionId || {},
      },
    )
    : null;

  return {
    id: alert.id,
    label: alert.label || alertSummaryLabel(alert),
    sourceTag: classifyAlertSourceTag(alert, group),
    summary: alertSummaryLabel(alert),
    distanceText: formatAlertDistanceText(alert, ctx),
    active,
    triggered: triggered || !!evalMsg,
    triggeredNow: !!evalMsg,
    lastCheckedLabel: formatLastCheckedLabel(alert.updatedAt),
  };
}

export function buildGroupAlertPanelModel(group, allAlerts, ctx) {
  const matched = alertsForGroup(group, allAlerts);
  const activeCount = matched.filter(isAlertActive).length;
  const items = matched.map((a) => enrichAlertRow(a, ctx, group));
  return { activeCount, total: matched.length, items };
}

export function holdingGroupKey(group) {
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

export function buildHoldingAlertUiContext(symbol, holdings, opts = {}) {
  const sym = String(symbol || '').toUpperCase();
  const spot = num(opts.underlyingPrice);
  const mr = num(opts.mr);
  const mrMap = {};
  if (mr != null) mrMap[sym] = { value: mr };
  else if (opts.mrMap) Object.assign(mrMap, opts.mrMap);
  return {
    quotes: spot != null ? { [sym]: spot } : (opts.quotes || {}),
    mrMap,
    holdingsByPositionId: holdingsByPositionIdFromList(holdings),
    now: opts.now || new Date(),
  };
}