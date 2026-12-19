import { daysToExpiry } from './snaptrade-holdings.mjs';
import { isRetiredAutoHoldingAlert } from './holding-alerts-retired.mjs';

export const HOLDING_ALERT_TYPES = new Set([
  'price_above',
  'price_below',
  'option_near_strike_pct',
  'option_dte',
  'mr_plus_2',
  'mr_minus_2',
]);

export function validateHoldingAlertInput(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'body required' };
  const type = String(body.type || '').trim();
  if (!HOLDING_ALERT_TYPES.has(type)) return { ok: false, error: 'invalid alert type' };
  const symbol = String(body.symbol || '').toUpperCase().trim();
  if (!symbol) return { ok: false, error: 'symbol required' };
  const positionId = body.positionId != null ? String(body.positionId) : null;
  const params = body.params && typeof body.params === 'object' ? { ...body.params } : {};

  if (type === 'price_above' || type === 'price_below') {
    const p = Number(params.price);
    if (!Number.isFinite(p) || p <= 0) return { ok: false, error: 'params.price must be a positive number' };
    params.price = p;
  }
  if (type === 'option_near_strike_pct') {
    const pct = Number(params.pct);
    if (!Number.isFinite(pct) || pct <= 0) return { ok: false, error: 'params.pct required' };
    params.pct = pct;
    if (!positionId) return { ok: false, error: 'positionId required for option alerts' };
  }
  if (type === 'option_dte') {
    const days = Number(params.days);
    if (!Number.isFinite(days) || days < 0) return { ok: false, error: 'params.days required' };
    params.days = days;
    if (!positionId) return { ok: false, error: 'positionId required for option alerts' };
  }

  return {
    ok: true,
    alert: { type, symbol, positionId, params },
  };
}

/**
 * Evaluate one alert against live context. Returns trigger message or null.
 * @param {object} alert - row from DB (parsed params)
 * @param {object} ctx - { quotes: {SYM: number}, mrMap, holdingsByPositionId }
 */
export function evaluateHoldingAlert(alert, ctx) {
  if (!alert || alert.armed === 0 || alert.armed === false) return null;
  if (isRetiredAutoHoldingAlert(alert)) return null;
  const type = alert.type;
  const sym = String(alert.symbol || '').toUpperCase();
  const quote = ctx.quotes && ctx.quotes[sym];
  const mr = ctx.mrMap && ctx.mrMap[sym];
  const mrVal = mr && mr.value != null ? Number(mr.value) : null;

  if (type === 'price_above') {
    const thr = Number(alert.params.price);
    if (quote != null && quote >= thr) return `${sym} is at $${quote.toFixed(2)} (alert: above $${thr})`;
  }
  if (type === 'price_below') {
    const thr = Number(alert.params.price);
    if (quote != null && quote <= thr) return `${sym} is at $${quote.toFixed(2)} (alert: below $${thr})`;
  }
  if (type === 'mr_plus_2') {
    if (mrVal != null && mrVal >= 2) return `${sym} MR reading ${mrVal.toFixed(2)} (alert: +2)`;
  }
  if (type === 'mr_minus_2') {
    if (mrVal != null && mrVal <= -2) return `${sym} MR reading ${mrVal.toFixed(2)} (alert: −2)`;
  }

  const pos = alert.positionId && ctx.holdingsByPositionId
    ? ctx.holdingsByPositionId[alert.positionId]
    : null;
  if (type === 'option_near_strike_pct' && pos && pos.type === 'option' && pos.units < 0) {
    const strike = pos.option && pos.option.strike;
    const pct = Number(alert.params.pct);
    if (quote != null && strike != null && strike > 0) {
      const distPct = Math.abs(quote - strike) / strike * 100;
      if (distPct <= pct) {
        return `Short ${pos.option.right} ${sym} $${strike}: spot $${quote.toFixed(2)} within ${pct}% of strike`;
      }
    }
  }
  if (type === 'option_dte' && pos && pos.type === 'option') {
    const dte = daysToExpiry(pos.option && pos.option.expiry);
    const maxDays = Number(alert.params.days);
    if (dte != null && dte <= maxDays) {
      return `${sym} option expires in ${dte} day(s) (alert: ≤${maxDays} DTE)`;
    }
  }
  return null;
}

export function alertSummaryLabel(alert) {
  const p = alert.params || {};
  switch (alert.type) {
    case 'price_above': return `${alert.symbol} above $${p.price}`;
    case 'price_below': return `${alert.symbol} below $${p.price}`;
    case 'option_near_strike_pct': return `Short option within ${p.pct}% of strike`;
    case 'option_dte': return `Option ≤ ${p.days} DTE`;
    case 'mr_plus_2': return `${alert.symbol} MR ≥ +2`;
    case 'mr_minus_2': return `${alert.symbol} MR ≤ −2`;
    default: return alert.type;
  }
}