/**
 * Inject holding-alert-display.mjs into marketwatch-dev.html (browser Front names).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const mjs = readFileSync(join(root, 'holding-alert-display.mjs'), 'utf8');

const start = mjs.indexOf('export const HOLDING_ALERT_CHECK_SCHEDULE');
const end = mjs.indexOf('export function buildHoldingAlertUiContext');
const tailEnd = mjs.indexOf('\n', mjs.lastIndexOf('}'));
if (start < 0 || end < 0) throw new Error('holding-alert-display.mjs slice anchors missing');

let chunk = mjs.slice(start, end) + mjs.slice(end);

const replacers = [
  [/^export const HOLDING_ALERT_CHECK_SCHEDULE/gm, 'const HOLDING_ALERT_CHECK_SCHEDULE'],
  [/^export function /gm, 'function ha'],
  [/^function haholdingsByPositionIdFromList/gm, 'function haHoldingsByPosMap'],
  [/^function hagroupLegPositionIds/gm, 'function haGroupLegIds'],
  [/^function haisAlertActive/gm, 'function haIsActive'],
  [/^function haalertMatchesGroup/gm, 'function haMatchesGroup'],
  [/^function haalertMatchesPosition/gm, 'function haMatchesPosition'],
  [/^function haalertsForGroup/gm, 'function haAlertsForGroup'],
  [/^function haalertsForPosition/gm, 'function haAlertsForPosition'],
  [/^function hacountActiveAlertsForGroup/gm, 'function haActiveCountGroup'],
  [/^function hacountActiveAlertsForPosition/gm, 'function haActiveCountPosition'],
  [/^function haclassifyAlertSourceTag/gm, 'function haSourceTag'],
  [/^function haformatAlertDistanceText/gm, 'function haDistanceText'],
  [/^function haformatLastCheckedLabel/gm, 'function haLastChecked'],
  [/^function haenrichAlertRow/gm, 'function haEnrichRow'],
  [/^function habuildGroupAlertPanelModel/gm, 'function haGroupPanel'],
  [/^function haholdingGroupKey/gm, 'function haGroupKey'],
  [/^function habuildHoldingAlertUiContext/gm, 'function haUiContext'],
  [/\bholdingsByPositionIdFromList\(/g, 'haHoldingsByPosMap('],
  [/\bgroupLegPositionIds\(/g, 'haGroupLegIds('],
  [/\bisAlertActive\(/g, 'haIsActive('],
  [/\bisAlertActive\b/g, 'haIsActive'],
  [/\balertMatchesGroup\(/g, 'haMatchesGroup('],
  [/\balertMatchesPosition\(/g, 'haMatchesPosition('],
  [/\balertsForGroup\(/g, 'haAlertsForGroup('],
  [/\balertsForPosition\(/g, 'haAlertsForPosition('],
  [/\bcountActiveAlertsForGroup\(/g, 'haActiveCountGroup('],
  [/\bcountActiveAlertsForPosition\(/g, 'haActiveCountPosition('],
  [/\bclassifyAlertSourceTag\(/g, 'haSourceTag('],
  [/\bformatAlertDistanceText\(/g, 'haDistanceText('],
  [/\bformatLastCheckedLabel\(/g, 'haLastChecked('],
  [/\benrichAlertRow\(/g, 'haEnrichRow('],
  [/\bbuildGroupAlertPanelModel\(/g, 'haGroupPanel('],
  [/\bholdingGroupKey\(/g, 'haGroupKey('],
  [/\bbuildHoldingAlertUiContext\(/g, 'haUiContext('],
  [/\bnum\(/g, 'hmNum('],
  [/^function num\(v\)[\s\S]*?^}\n/m, ''],
  [/\bmrValueForSymbol\(/g, 'haMrVal('],
  [/\bholdingAlertFingerprint\(/g, 'hmAlertFingerprint('],
  [/\blauraHoldingAlertPresets\(/g, 'hmLauraAlertPresets('],
  [/\balertSummaryLabel\(/g, 'haAlertLabel('],
  [/\bevaluateHoldingAlert\(/g, 'haEvaluate('],
  [/\bdaysToExpiry\(/g, 'hmDaysToExpiry('],
  [/\bisRetiredAutoHoldingAlert\(/g, 'haRetiredAutoAlert('],
  [/\bisRetiredAutoHoldingAlert\b/g, 'haRetiredAutoAlert'],
];

for (const [re, to] of replacers) chunk = chunk.replace(re, () => to);

chunk = chunk.replace(/^function hmNum\(v\) \{[\s\S]*?^}\n\n/m, '');

// Never pass a replacement string containing $' / $& — inline helpers use ' above $' + ...
const haMrValAndEvalBlock = `function haMrVal(mrMap, sym) {
  var row = mrMap && mrMap[sym];
  if (row == null) return null;
  if (typeof row === 'number') return row;
  if (row.value != null) return hmNum(row.value);
  return null;
}
function haAlertLabel(alert) {
  var p = (alert && alert.params) || {};
  switch (alert.type) {
    case 'price_above': return alert.symbol + ' above $' + p.price;
    case 'price_below': return alert.symbol + ' below $' + p.price;
    case 'option_near_strike_pct': return 'Short option within ' + p.pct + '% of strike';
    case 'option_dte': return 'Option ≤ ' + p.days + ' DTE';
    case 'mr_plus_2': return alert.symbol + ' MR ≥ +2';
    case 'mr_minus_2': return alert.symbol + ' MR ≤ −2';
    default: return alert.type;
  }
}
function haRetiredAutoAlert(alert) {
  if (!alert || !alert.type) return false;
  var p = (alert.params && typeof alert.params === 'object') ? alert.params : {};
  if (alert.type === 'option_dte') {
    var days = Number(p.days);
    if (days === 90 || days === 21) return true;
  }
  if (alert.type === 'option_near_strike_pct' && Number(p.pct) === 10) return true;
  return false;
}
function haEvaluate(alert, ctx) {
  if (!alert || alert.armed === 0 || alert.armed === false) return null;
  if (haRetiredAutoAlert(alert)) return null;
  var type = alert.type, sym = String(alert.symbol || '').toUpperCase();
  var quote = ctx.quotes && ctx.quotes[sym];
  var mrV = haMrVal(ctx.mrMap, sym);
  if (type === 'price_above') {
    var thrA = hmNum(alert.params.price);
    if (quote != null && thrA != null && quote >= thrA) return sym + ' above $' + thrA;
  }
  if (type === 'price_below') {
    var thrB = hmNum(alert.params.price);
    if (quote != null && thrB != null && quote <= thrB) return sym + ' below $' + thrB;
  }
  if (type === 'mr_plus_2' && mrV != null && mrV >= 2) return sym + ' MR +2';
  if (type === 'mr_minus_2' && mrV != null && mrV <= -2) return sym + ' MR −2';
  var pos = alert.positionId && ctx.holdingsByPositionId ? ctx.holdingsByPositionId[String(alert.positionId)] : null;
  if (type === 'option_near_strike_pct' && pos && pos.type === 'option' && hmNum(pos.units) < 0) {
    var strike = hmNum(pos.option && pos.option.strike), pct = hmNum(alert.params.pct);
    if (quote != null && strike != null && pct != null) {
      var distPct = Math.abs(quote - strike) / strike * 100;
      if (distPct <= pct) return 'near strike';
    }
  }
  if (type === 'option_dte' && pos && pos.type === 'option') {
    var dte = hmDaysToExpiry(pos.option && pos.option.expiry), maxDays = hmNum(alert.params.days);
    if (dte != null && maxDays != null && dte <= maxDays) return 'dte';
  }
  return null;
}
`;

chunk = chunk.replace(
  /^function haMrVal\(mrMap, sym\) {[\s\S]*?^}\n/m,
  () => haMrValAndEvalBlock,
);

const block =
  '/* HOLDING_ALERT_DISPLAY_SYNC_START — generated by scripts/sync-holding-alert-display-front.mjs */\n' +
  chunk.trim() +
  '\n/* HOLDING_ALERT_DISPLAY_SYNC_END */\n';

const frontGlue = `var _holdingAlertGroupsByKey = {};
var _holdingAlertsExpanded = {};
function buildHoldingAlertsCtxForSymbol(sym) {
  var s = String(sym || '').toUpperCase();
  var spot = null;
  var d = cardData[s];
  if (d && d.price != null && isFinite(Number(d.price))) spot = Number(d.price);
  if (spot == null) {
    (_brokerageHoldings || []).forEach(function(h) {
      if (String(h.symbol || '').toUpperCase() === s && h.type === 'stock' && hmNum(h.price) != null) spot = hmNum(h.price);
    });
  }
  var mr = realMeanRev(s);
  return haUiContext(s, _brokerageHoldings, {
    underlyingPrice: spot,
    mr: mr != null && isFinite(mr) ? Number(mr) : null,
  });
}
function holdingsMrRecordForRoll(sym) {
  var s = hmMrNormTicker(sym);
  var api = _holdingsMrByTicker[s];
  if (!api) return null;
  return {
    value: api.mr_value != null ? Number(api.mr_value) : null,
    signal: api.signal,
    barKey: api.bar_key,
    updated_at: api.updated_at,
    updatedAt: api.updated_at,
  };
}
function holdingsGroupRollWindowOpen(group) {
  if (!group || (group.strategy !== 'MSL' && group.strategy !== 'SL')) return false;
  var st = hraRollWindowOpenFromMr(holdingsMrRecordForRoll(group.symbol), false);
  return !!(st.open && !st.stale);
}
var _proactiveRollEvalPromise = null;
function scheduleProactiveRollEvaluate() {
  if (!_authToken || !_brokerageEnabled) return;
  if (_proactiveRollEvalPromise) return;
  _proactiveRollEvalPromise = fetch(CF_PROXY + 'api/holding-roll-evaluate', { method: 'POST', headers: _mrAuthHeaders() })
    .then(function() { return loadHoldingAlerts(false); })
    .catch(function() {})
    .finally(function() { _proactiveRollEvalPromise = null; });
}
function renderHoldingsAlertBadgeHtml(group) {
  var gkey = haGroupKey(group);
  var ek = holdingEsc(gkey);
  var strat = group && group.strategy;
  var rollBadge = holdingsGroupRollWindowOpen(group) ? '<span class="holdings-roll-window-badge">Roll window open</span>' : '';
  if (AUTO_STRATEGIES.has(strat)) {
    var lc = lauraCountForGroup(group, _holdingAlertDefs || []);
    if (lc.active > 0) {
      return rollBadge + '<button type="button" class="holdings-alert-badge" onclick="toggleHoldingGroupAlerts(\\'' + ek + '\\')">Laura alerts ✓ (' + lc.active + ')</button>';
    }
    if (lc.total > 0) {
      return rollBadge + '<button type="button" class="holdings-alert-badge is-muted" onclick="toggleHoldingGroupAlerts(\\'' + ek + '\\')">Laura alerts (' + lc.active + '/' + lc.total + ')</button>';
    }
  }
  var panel = haGroupPanel(group, _holdingAlertDefs || [], buildHoldingAlertsCtxForSymbol(group.symbol));
  var active = panel.activeCount;
  var total = panel.total;
  if (total === 0) {
    return rollBadge + '<button type="button" class="holdings-alert-badge is-muted" onclick="toggleHoldingGroupAlerts(\\'' + ek + '\\')">No alerts</button>';
  }
  var label = active === 1 ? '🔔 1 alert' : ('🔔 ' + active + ' alerts');
  if (active === 0) {
    return rollBadge + '<button type="button" class="holdings-alert-badge is-muted" onclick="toggleHoldingGroupAlerts(\\'' + ek + '\\')">No active alerts</button>';
  }
  return rollBadge + '<button type="button" class="holdings-alert-badge" onclick="toggleHoldingGroupAlerts(\\'' + ek + '\\')">' + label + '</button>';
}
function renderHoldingsAlertsPanelHtml(group) {
  var gkey = haGroupKey(group);
  if (!_holdingAlertsExpanded[gkey]) return '';
  var panel = haGroupPanel(group, _holdingAlertDefs || [], buildHoldingAlertsCtxForSymbol(group.symbol));
  var html = '<div class="holdings-alerts-panel">';
  if (!panel.items.length) {
    html += '<p style="margin:0;color:var(--text-muted)">No alerts on this trade yet.</p>';
  } else {
    panel.items.forEach(function(item) {
      html += '<div class="holdings-alert-item">';
      html += '<div><span style="font-weight:700">' + item.sourceTag + '</span> — ' + item.summary + '</div>';
      html += '<div class="holdings-alert-distance">' + item.distanceText + '</div>';
      if (item.triggered || item.triggeredNow) html += '<span class="holdings-alert-triggered">Triggered</span>';
      if (item.lastCheckedLabel) html += '<span class="holdings-alert-checked">' + item.lastCheckedLabel + '</span>';
      html += '<button type="button" class="btn-cancel" style="padding:2px 8px;font-size:10px;margin-top:4px" onclick="deleteHoldingAlert(\\'' + holdingEsc(item.id) + '\\')">Remove</button>';
      html += '</div>';
    });
  }
  html += '<p class="holdings-alert-schedule-note">' + HOLDING_ALERT_CHECK_SCHEDULE + '</p>';
  html += '</div>';
  return html;
}
function toggleHoldingGroupAlerts(gkey) {
  _holdingAlertsExpanded[gkey] = !_holdingAlertsExpanded[gkey];
  renderHoldingsTable();
}
function holdingLegAlertBell(position) {
  var n = haActiveCountPosition(position, _holdingAlertDefs || []);
  if (n <= 0) return '';
  return '<span class="holdings-leg-bell" title="' + n + ' alert(s) on this leg">🔔</span>';
}
function updateHoldingManageLauraButton(presets) {
  var btn = document.getElementById('holding-manage-laura-alerts-btn');
  if (!btn) return;
  var plan = hmPlanLauraAlerts(presets || [], _holdingAlertDefs || []);
  if (!plan.toCreate.length) {
    btn.textContent = 'All set ✓';
    btn.disabled = true;
  } else {
    btn.textContent = 'Set Laura\\'s alerts';
    btn.disabled = false;
  }
}
`;

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_ALERT_DISPLAY_SYNC_START[\s\S]*?\/\* HOLDING_ALERT_DISPLAY_SYNC_END \*\//;
const glueRe = /var _holdingAlertGroupsByKey = \{[\s\S]*?function updateHoldingManageLauraButton\(presets\) \{[\s\S]*?^}\n/m;

if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
  if (glueRe.test(html)) html = html.replace(glueRe, () => frontGlue.trimEnd() + '\n');
  else {
    const after = html.indexOf('/* HOLDING_ALERT_DISPLAY_SYNC_END */');
    if (after < 0) throw new Error('HOLDING_ALERT_DISPLAY_SYNC_END missing');
    const ins = after + '/* HOLDING_ALERT_DISPLAY_SYNC_END */'.length;
    html = html.slice(0, ins) + '\n' + frontGlue + html.slice(ins);
  }
} else {
  const anchor =
    'function stashHoldingManagePayload(obj) {\n' +
    '  var id = \'hm\' + (++_holdingManageCounter);\n' +
    '  _holdingManagePayloads[id] = obj;\n' +
    '  return id;\n' +
    '}\n';
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('stashHoldingManagePayload anchor not found');
  const ins = idx + anchor.length;
  html = html.slice(0, ins) + '\n' + block + frontGlue + html.slice(ins);
}
writeFileSync(htmlPath, html);
console.log('Synced holding-alert-display front block');