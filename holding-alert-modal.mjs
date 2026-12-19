/**
 * Build rows for the in-app Add Alert modal (Laura vs safety net).
 */

import { holdingAlertFingerprint, lauraHoldingAlertPresets } from './holding-manage.mjs';

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function fp(body) {
  return holdingAlertFingerprint(body);
}

function isActive(existing, body) {
  const want = fp(body);
  return (existing || []).some((row) => fp({
    type: row.type,
    symbol: row.symbol,
    positionId: row.positionId,
    params: row.params,
  }) === want);
}

/** @param {object} preset @param {object} [group] @param {number|null} [spot] */
export function plainEnglishAlertLine(preset, group, spot) {
  if (preset && preset.description) return preset.description;
  const body = preset && preset.body;
  const sym = (body && body.symbol) || (group && group.symbol) || '';
  const t = body && body.type;
  const p = (body && body.params) || {};
  if (t === 'mr_minus_2') {
    if (group && group.strategy === 'CSP') {
      return `When ${sym} 4H MR hits −2 or lower, Laura treats that as a CSP income entry window — consider selling a new put if fundamentals still fit.`;
    }
    return `When ${sym} 4H MR hits −2 or lower, Laura opens the roll window (MSL Adjust / roll call down on SL) — review before forcing a trade.`;
  }
  if (t === 'mr_plus_2') {
    return `When ${sym} 4H MR is +2 or higher, Laura flags sell-side extension — covered-call income setup or informational “do not chase” for CC holders.`;
  }
  if (t === 'price_above' && p.price != null) {
    return `When ${sym} trades at or above $${p.price}, Laura would roll the collar forward or revisit your short-call / breakeven plan.`;
  }
  if (t === 'option_near_strike_pct') {
    return `When spot is within ${p.pct}% of your short strike, you are in assignment territory — Laura would buy-to-close or roll, not ignore the leg.`;
  }
  if (t === 'option_dte') {
    return `When this leg has ${p.days} DTE or less, check Laura’s 80–90% buy-to-close rule or the income roll window (14–21 DTE).`;
  }
  if (t === 'price_below') {
    return `When ${sym} falls to $${p.price} or below, review support and whether to defend or exit the stock.`;
  }
  if (preset && preset.source) return preset.source;
  return preset && preset.label ? preset.label : 'Alert';
}

function shortCallPremium(group) {
  for (const leg of group.legs || []) {
    const pos = leg.position || {};
    if (pos.type === 'option' && pos.option && pos.option.right === 'call' && num(leg.units) < 0) {
      return Math.abs(num(pos.avgCost) || 0);
    }
  }
  return null;
}

function pseudoGroupFromPosition(position, symbol) {
  if (!position) return { strategy: 'Custom', symbol, legs: [] };
  if (position.type === 'stock') return { strategy: 'Custom', symbol, legs: [{ id: position.id, units: position.units, position }] };
  return {
    strategy: 'Custom',
    symbol,
    legs: [{ id: position.id, units: position.units, position }],
  };
}

function stockOnlyRows(symbol, spot, existing) {
  const sym = String(symbol || '').toUpperCase();
  const defPrice = spot != null && spot > 0 ? Math.round(spot * 100) / 100 : 100;
  const templates = [
    {
      key: 'mr_plus_2',
      label: `${sym} MR ≥ +2 (4H)`,
      description: `When ${sym} 4H MR reaches +2, Laura flags an extended/sell-side reading — informational for shares you are holding.`,
      body: { type: 'mr_plus_2', symbol: sym, positionId: null, params: {} },
      section: 'laura',
      defaultChecked: true,
    },
    {
      key: 'mr_minus_2',
      label: `${sym} MR ≤ −2 (4H)`,
      description: `When ${sym} 4H MR hits −2, Laura treats that as a potential accumulation / buy-the-dip signal for stock positions.`,
      body: { type: 'mr_minus_2', symbol: sym, positionId: null, params: {} },
      section: 'laura',
      defaultChecked: true,
    },
    {
      key: 'price_above',
      label: `Price above $${defPrice}`,
      description: `When ${sym} trades above your target price, decide whether to trim shares or set a trailing plan.`,
      body: { type: 'price_above', symbol: sym, positionId: null, params: { price: defPrice } },
      section: 'safety',
      defaultChecked: false,
      inputs: [{ param: 'price', label: 'Price above ($)', type: 'number', value: defPrice }],
    },
    {
      key: 'price_below',
      label: `Price below $${Math.max(1, Math.round(defPrice * 0.85 * 100) / 100)}`,
      description: `When ${sym} breaks below your floor, review support / stop — the app does not auto-sell.`,
      body: { type: 'price_below', symbol: sym, positionId: null, params: { price: Math.max(1, Math.round(defPrice * 0.85 * 100) / 100) } },
      section: 'safety',
      defaultChecked: false,
      inputs: [{ param: 'price', label: 'Price below ($)', type: 'number', value: Math.max(1, Math.round(defPrice * 0.85 * 100) / 100) }],
    },
  ];
  return templates.map((row) => ({
    ...row,
    alreadyActive: isActive(existing, row.body),
    disabled: isActive(existing, row.body),
  }));
}

function customSafetyRows(symbol, position, spot, group) {
  const sym = String(symbol || '').toUpperCase();
  const pid = position && position.id ? position.id : null;
  const isShortOpt = position && position.type === 'option' && num(position.units) < 0;
  const strike = position && position.option ? num(position.option.strike) : null;
  const rows = [];
  if (isShortOpt && strike != null) {
    rows.push({
      key: 'near_strike',
      label: 'Short option near strike (%)',
      description: 'When spot crowds your short strike, assignment risk rises — Laura would close or roll the leg.',
      body: { type: 'option_near_strike_pct', symbol: sym, positionId: pid, params: { pct: 3 } },
      section: 'safety',
      defaultChecked: false,
      inputs: [{ param: 'pct', label: 'Within % of strike', type: 'number', value: 3 }],
    });
  }
  if (position && position.type === 'option') {
    rows.push({
      key: 'dte',
      label: 'Option DTE reminder',
      description: 'Fires when days-to-expiry are low so you can roll or buy-to-close before gamma picks up.',
      body: { type: 'option_dte', symbol: sym, positionId: pid, params: { days: 7 } },
      section: 'safety',
      defaultChecked: false,
      inputs: [{ param: 'days', label: 'DTE ≤', type: 'number', value: 7 }],
    });
  }
  const spotNum = num(spot);
  const defUp = spotNum != null && spotNum > 0 ? Math.round(spotNum * 1.05 * 100) / 100 : 100;
  const defDn = spotNum != null && spotNum > 0 ? Math.round(spotNum * 0.92 * 100) / 100 : 50;
  const ccBe = group && group.strategy === 'CC' && num(group.callStrike) != null
    ? num(group.callStrike) + (shortCallPremium(group) || 0)
    : null;
  rows.push({
    key: 'px_above',
    label: ccBe != null ? `Price above breakeven (~$${ccBe.toFixed(2)})` : `Price above $${defUp}`,
    description: ccBe != null
      ? 'When spot is at/above your covered-call breakeven, Laura decides whether to roll the call vs risk assignment.'
      : `When ${sym} rallies above your custom level, use it as a trim or roll reminder.`,
    body: { type: 'price_above', symbol: sym, positionId: null, params: { price: ccBe != null ? ccBe : defUp } },
    section: 'safety',
    defaultChecked: false,
    inputs: [{ param: 'price', label: 'Price above ($)', type: 'number', value: ccBe != null ? ccBe : defUp }],
  });
  rows.push({
    key: 'px_below',
    label: `Price below $${defDn}`,
    description: `When ${sym} sells off below your line, reassess thesis or hedges — app notifies only.`,
    body: { type: 'price_below', symbol: sym, positionId: null, params: { price: defDn } },
    section: 'safety',
    defaultChecked: false,
    inputs: [{ param: 'price', label: 'Price below ($)', type: 'number', value: defDn }],
  });
  return rows;
}

/**
 * @param {{ group?: object, position?: object, symbol: string, spot?: number|null, existingAlerts?: object[] }} ctx
 */
export function buildHoldingAlertModalPlan(ctx) {
  const symbol = String(ctx.symbol || '').toUpperCase();
  const existing = ctx.existingAlerts || [];
  const position = ctx.position || null;
  const spot = num(ctx.spot);
  const group = ctx.group || null;
  const isPlainStock = position && position.type === 'stock' && !group;

  if (isPlainStock || (!group && position && position.type === 'stock')) {
    const rows = stockOnlyRows(symbol, spot, existing);
    return {
      symbol,
      strategy: 'Stock',
      spot,
      laura: rows.filter((r) => r.section === 'laura'),
      safety: rows.filter((r) => r.section === 'safety'),
    };
  }

  const g = group || pseudoGroupFromPosition(position, symbol);
  const presets = lauraHoldingAlertPresets(g);
  const laura = [];
  const safety = [];
  const seenFp = new Set();

  for (const preset of presets) {
    const active = isActive(existing, preset.body);
    const row = {
      key: fp(preset.body),
      label: preset.label,
      description: plainEnglishAlertLine(preset, g, spot),
      body: { ...preset.body },
      section: preset.kind === 'laura' ? 'laura' : 'safety',
      defaultChecked: preset.kind === 'laura' && !active,
      alreadyActive: active,
      disabled: active,
    };
    seenFp.add(row.key);
    if (row.section === 'laura') laura.push(row);
    else safety.push(row);
  }

  for (const row of customSafetyRows(symbol, position, spot, g)) {
    const body = row.body;
    const k = fp(body);
    if (seenFp.has(k)) continue;
    seenFp.add(k);
    safety.push({
      ...row,
      alreadyActive: isActive(existing, body),
      disabled: isActive(existing, body),
    });
  }

  return {
    symbol,
    strategy: g.strategy || 'Custom',
    spot,
    laura,
    safety,
  };
}