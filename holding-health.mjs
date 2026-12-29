/**
 * Trade health score for My Holdings cards (0–100, plain-English reasons).
 * Thresholds live in HEALTH_RULES — see ONBOARDING.md §7 trade health check.
 */

import {
  cushionAboveStrike,
  distanceBelowStrike,
  shortPutStrikeForGroup,
  shortCallStrikeForGroup,
  summarizeGroupPnl,
} from './holding-manage.mjs';
import { rollWindowOpenFromMr, buyDivConfirmedFromMrRecord } from './holding-roll-auto.mjs';
import { daysToExpiry } from './snaptrade-holdings.mjs';
import { countActiveAlertsForGroup, countActiveAlertsForPosition } from './holding-alert-display.mjs';
import { formatHealthPrice, formatHealthStrike, normalizeUnderlyingPrice } from './holding-quote.mjs';
import {
  buildMrGaugeModel,
  buildUngradedStockShareHealth,
  normalizeMrTicker,
  resolveHoldingsMr,
} from './holding-mr.mjs';

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/**
 * All scoring thresholds — swap Laura numbers here without touching logic.
 * Each entry is tagged `source: 'laura'` or `'app'`.
 */
export const HEALTH_RULES = {
  levels: {
    goodMin: { value: 75, source: 'app' },
    watchMin: { value: 50, source: 'app' },
  },
  shared: {
    noAlerts: { penalty: 8, weight: 10, source: 'app' },
    priceMissing: { weight: 0, source: 'app' },
    pnl: {
      watchLossPct: { value: 25, penalty: 15, weight: 35, source: 'app' },
      actLossPct: { value: 50, penalty: 30, weight: 70, source: 'app' },
    },
    putCushion: {
      goodMinPct: { value: 15, source: 'app' },
      watchMinPct: { value: 5, source: 'app' },
      watchPenalty: { value: 20, weight: 50, source: 'app' },
      actPenalty: { value: 38, weight: 90, source: 'app' },
      belowStrikePenalty: { value: 45, weight: 100, source: 'app' },
    },
    callDistance: {
      goodMinPct: { value: 15, source: 'app' },
      watchMinPct: { value: 5, source: 'app' },
      watchPenalty: { value: 20, weight: 48, source: 'app' },
      actPenalty: { value: 38, weight: 88, source: 'app' },
      aboveStrikePenalty: { value: 45, weight: 100, source: 'app' },
    },
  },
  CSP: {
    lauraTakeProfit: {
      minProfitPctOfMax: { value: 80, source: 'laura' },
      maxMarkPctOfCredit: { value: 20, source: 'laura' },
      penalty: { value: 15, weight: 46, source: 'laura' },
    },
    incomeDte: {
      watchDays: { value: 21, penalty: 18, weight: 40, source: 'app' },
      actDays: { value: 7, penalty: 35, weight: 85, source: 'app' },
    },
    usesPutCushion: { value: true, source: 'app' },
  },
  CC: {
    lauraTakeProfit: {
      minProfitPctOfMax: { value: 80, source: 'laura' },
      maxMarkPctOfCredit: { value: 20, source: 'laura' },
      penalty: { value: 15, weight: 46, source: 'laura' },
    },
    lauraBreakeven: {
      penalty: { value: 45, weight: 96, source: 'laura' },
    },
    lauraMrHoldInfo: {
      mrMin: { value: 2, source: 'laura' },
    },
    incomeDte: {
      watchDays: { value: 21, penalty: 18, weight: 40, source: 'app' },
      actDays: { value: 7, penalty: 35, weight: 85, source: 'app' },
    },
    usesCallDistance: { value: true, source: 'app' },
  },
  SL: {
    lauraBottomSignal: {
      mrMax: { value: -2, source: 'laura' },
      honorsBuyDivergence: { value: true, source: 'laura' },
      penalty: 18,
      weight: 56,
      source: 'laura',
    },
    leapsDteAct: {
      actDays: { value: 90, penalty: 35, weight: 80, source: 'app' },
    },
    usesPutCushion: { value: true, source: 'app' },
  },
  MSL: {
    lauraBottomSignal: {
      mrMax: { value: -2, source: 'laura' },
      honorsBuyDivergence: { value: true, source: 'laura' },
      penalty: 18,
      weight: 58,
      source: 'laura',
    },
    lauraShortPutTakeProfit: {
      minProfitPctOfMax: { value: 80, source: 'laura' },
      maxMarkPctOfCredit: { value: 20, source: 'laura' },
      penalty: { value: 15, weight: 44, source: 'laura' },
    },
    leapsDte: {
      watchDays: { value: 120, penalty: 18, weight: 38, source: 'app' },
      actDays: { value: 90, penalty: 35, weight: 80, source: 'app' },
    },
    usesPutCushion: { value: true, source: 'app' },
  },
  Collar: {
    lauraCapAtCall: {
      penalty: { value: 45, weight: 100, source: 'laura' },
    },
    incomeDte: {
      watchDays: { value: 21, penalty: 18, weight: 40, source: 'app' },
      actDays: { value: 7, penalty: 35, weight: 85, source: 'app' },
    },
    usesPutCushion: { value: true, source: 'app' },
    usesCallDistance: { value: true, source: 'app' },
  },
  Custom: {
    expiryDteWatch: { value: 21, penalty: 15, weight: 30, source: 'app' },
    usesPutCushion: { value: true, source: 'app' },
    usesCallDistance: { value: true, source: 'app' },
  },
  Stock: {
    pnlOnly: { value: true, source: 'app' },
  },
  Other: {
    pnlOnly: { value: true, source: 'app' },
  },
};

export const HEALTH_LEVEL_RANK = { act: 0, at_risk: 1, watch: 2, good: 3 };

const ROLL_WAIT_STRATEGIES = new Set(['SL', 'MSL']);

const HOLDING_ACTION_REASON_PATTERNS = [
  /take profit|buy-to-close|buy to close/i,
  /Only \d+ days left on this income/i,
  /Price .+ is .+ below your .+ put/i,
  /Through the cap/i,
  /at\/above breakeven/i,
  /LEAPS has \d+ days left/i,
  /Bottom signal/i,
];

/** Same MR record shape as holdings roll UI / proactive roll alerts. */
export function mrRecordFromHealthCtx(ctx) {
  if (ctx?.mrResolved && typeof ctx.mrResolved === 'object') {
    const r = ctx.mrResolved;
    if (r.value != null || r.barKey != null || r.updatedAt != null || r.signal != null) return r;
  }
  const api = ctx?.mrApiSignal;
  if (api && typeof api === 'object') {
    return {
      value: api.mr_value ?? api.value ?? ctx.mr,
      signal: api.signal,
      barKey: api.bar_key ?? api.barKey,
      updatedAt: api.updated_at ?? api.updatedAt,
    };
  }
  if (ctx?.mr != null) return { value: ctx.mr };
  return null;
}

/** Roll window open — uses rollWindowOpenFromMr (planner / proactive roll), not a duplicate threshold. */
export function lauraRollWindowOpenForHoldings(ctx) {
  const nowMs = ctx?.now instanceof Date ? ctx.now.getTime() : (ctx?.nowMs ?? Date.now());
  const mrRec = mrRecordFromHealthCtx(ctx);
  const buyDiv = !!(
    ctx?.buyDivConfirmed
    || buyDivConfirmedFromMrRecord(mrRec)
    || buyDivConfirmedFromMrRecord(ctx?.mrApiSignal)
  );
  const st = rollWindowOpenFromMr(mrRec, buyDiv, nowMs);
  return !st.stale && st.open;
}

const SL_MSL_ACTION_REASON_PATTERNS = [
  /take profit|buy-to-close|buy to close/i,
  /LEAPS has \d+ days left/i,
];

/** True when Laura / app rules say there is something to do now (not “wait for roll window”). */
export function holdingNeedsActionNow(group, ctx, health) {
  const strat = group?.strategy || 'Other';
  if (ROLL_WAIT_STRATEGIES.has(strat)) {
    if (lauraRollWindowOpenForHoldings(ctx)) return true;
    const reasons = health?.reasons || [];
    for (const raw of reasons) {
      const t = stripHealthReasonPrefix(raw);
      for (const re of SL_MSL_ACTION_REASON_PATTERNS) {
        if (re.test(t)) return true;
      }
    }
    return false;
  }
  const reasons = health?.reasons || [];
  for (const raw of reasons) {
    const t = stripHealthReasonPrefix(raw);
    for (const re of HOLDING_ACTION_REASON_PATTERNS) {
      if (re.test(t)) return true;
    }
  }
  return false;
}

export function resolveHoldingHealthLevel(group, ctx, health) {
  const strat = group?.strategy || 'Other';
  if (health.level === 'good' && !holdingNeedsActionNow(group, ctx, health)) return 'good';
  if (holdingNeedsActionNow(group, ctx, health)) return 'act';
  if (ROLL_WAIT_STRATEGIES.has(strat) && health.level !== 'good') return 'at_risk';
  return health.level;
}

export function holdingAtRiskRollWaitSuffix() {
  return 'Laura waits for MR ≤ −2 or a buy divergence';
}

export function putCushionStrikeForGroup(group) {
  const strat = group && group.strategy;
  if (strat === 'Collar') return num(group.putStrike);
  return shortPutStrikeForGroup(group);
}

export function levelFromHealthScore(score) {
  const goodMin = HEALTH_RULES.levels.goodMin.value;
  const watchMin = HEALTH_RULES.levels.watchMin.value;
  if (score >= goodMin) return 'good';
  if (score >= watchMin) return 'watch';
  return 'act';
}

export function bottomSignalOpen(ctx, rule) {
  if (!rule) return false;
  if (rule.honorsBuyDivergence?.value && ctx && ctx.buyDivConfirmed) return true;
  const mr = num(ctx && ctx.mr);
  const maxMr = rule.mrMax?.value;
  return mr != null && maxMr != null && mr <= maxMr;
}

/** @returns {{ creditPerShare: number, markPerShare: number, profitPctOfMax: number, markPctOfCredit: number }|null} */
export function shortOptionCreditMetrics(position) {
  if (!position || position.type !== 'option') return null;
  const units = num(position.units);
  if (units == null || units >= 0) return null;
  const creditPerShare = num(position.avgCost);
  const markPerShare = num(position.price);
  if (creditPerShare == null || markPerShare == null || creditPerShare <= 0) return null;
  const credit = Math.abs(creditPerShare);
  const markPctOfCredit = (markPerShare / credit) * 100;
  const profitPctOfMax = ((credit - markPerShare) / credit) * 100;
  return { creditPerShare: credit, markPerShare, profitPctOfMax, markPctOfCredit };
}

function findShortOptionLeg(group, right) {
  for (const leg of group.legs || []) {
    const pos = leg.position || {};
    const units = num(leg.units != null ? leg.units : pos.units);
    if (pos.type !== 'option' || !pos.option || units == null || units >= 0) continue;
    if (right && pos.option.right !== right) continue;
    return Object.assign({}, pos, { units });
  }
  return null;
}

function reasonTag(source) {
  return source === 'laura' ? 'Laura rule' : 'Safety net (app)';
}

function formatReason(source, text) {
  return `${reasonTag(source)} — ${text}`;
}

function pushPenalty(bucket, scoreRef, rule, text) {
  scoreRef.score -= rule.penalty;
  const source = rule.source || 'app';
  bucket.push({
    w: rule.weight,
    source,
    kind: source === 'laura' ? 'laura' : 'app',
    text: formatReason(source, text),
  });
}

function pushNote(bucket, source, text, weight) {
  bucket.push({ w: weight || 1, source, kind: source === 'laura' ? 'laura' : 'app', text: formatReason(source, text) });
}

function pctBelowStrike(spot, strike) {
  if (strike == null || strike <= 0 || spot == null) return null;
  return ((strike - spot) / strike) * 100;
}

function pctAboveStrike(spot, strike) {
  if (strike == null || strike <= 0 || spot == null) return null;
  return ((spot - strike) / strike) * 100;
}

function applyPutCushionRules(group, spot, stratRules, bucket, scoreRef) {
  if (!stratRules.usesPutCushion?.value) return;
  const cfg = HEALTH_RULES.shared.putCushion;
  const putK = putCushionStrikeForGroup(group);
  if (putK == null || spot == null) return;
  const px = formatHealthPrice(spot);
  const stk = formatHealthStrike(putK);
  if (spot < putK) {
    const below = pctBelowStrike(spot, putK);
    const tail = below != null ? `${below.toFixed(1)}% below` : 'below';
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.belowStrikePenalty.value,
      weight: cfg.belowStrikePenalty.weight,
      source: cfg.belowStrikePenalty.source,
    }, `Price ${px} is ${tail} your ${stk} put`);
    return;
  }
  const cush = cushionAboveStrike(spot, putK);
  if (!cush) return;
  if (cush.pct < cfg.watchMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.actPenalty.value,
      weight: cfg.actPenalty.weight,
      source: cfg.actPenalty.source,
    }, `Price ${px} is only ${cush.pct.toFixed(1)}% above your ${stk} put`);
  } else if (cush.pct < cfg.goodMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.watchPenalty.value,
      weight: cfg.watchPenalty.weight,
      source: cfg.watchPenalty.source,
    }, `Price ${px} is ${cush.pct.toFixed(1)}% above your ${stk} put — getting close`);
  }
}

function applyCallDistanceRules(group, spot, stratRules, bucket, scoreRef) {
  if (!stratRules.usesCallDistance?.value) return;
  const cfg = HEALTH_RULES.shared.callDistance;
  const callK = shortCallStrikeForGroup(group);
  if (callK == null || spot == null) return;
  const px = formatHealthPrice(spot);
  const stk = formatHealthStrike(callK);
  if (spot > callK) {
    const above = pctAboveStrike(spot, callK);
    const tail = above != null ? `${above.toFixed(1)}% above` : 'above';
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.aboveStrikePenalty.value,
      weight: cfg.aboveStrikePenalty.weight,
      source: cfg.aboveStrikePenalty.source,
    }, `Price ${px} is ${tail} your ${stk} call`);
    return;
  }
  const dist = distanceBelowStrike(spot, callK);
  if (!dist) return;
  if (dist.pct < cfg.watchMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.actPenalty.value,
      weight: cfg.actPenalty.weight,
      source: cfg.actPenalty.source,
    }, `Price ${px} is only ${dist.pct.toFixed(1)}% below your ${stk} call`);
  } else if (dist.pct < cfg.goodMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.watchPenalty.value,
      weight: cfg.watchPenalty.weight,
      source: cfg.watchPenalty.source,
    }, `Price ${px} is ${dist.pct.toFixed(1)}% below your ${stk} call — moving closer`);
  }
}

function lauraTakeProfitFired(metrics, cfg) {
  if (!metrics || !cfg) return false;
  const minProfit = cfg.minProfitPctOfMax?.value ?? 80;
  const maxRemain = cfg.maxMarkPctOfCredit?.value ?? 20;
  return metrics.profitPctOfMax >= minProfit || metrics.markPctOfCredit <= maxRemain;
}

function applyLauraTakeProfit(group, strat, stratRules, bucket, scoreRef) {
  if (strat === 'CSP' || strat === 'CC') {
    const cfg = stratRules.lauraTakeProfit;
    if (!cfg) return;
    const right = strat === 'CSP' ? 'put' : 'call';
    const pos = findShortOptionLeg(group, right);
    const m = shortOptionCreditMetrics(pos);
    if (!lauraTakeProfitFired(m, cfg)) return;
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.penalty.value,
      weight: cfg.penalty.weight,
      source: cfg.penalty.source,
    }, `Take profit (${Math.round(m.profitPctOfMax)}% of max)`);
    return;
  }
  if (strat === 'MSL' && stratRules.lauraShortPutTakeProfit) {
    const cfg = stratRules.lauraShortPutTakeProfit;
    const pos = findShortOptionLeg(group, 'put');
    const m = shortOptionCreditMetrics(pos);
    if (!lauraTakeProfitFired(m, cfg)) return;
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.penalty.value,
      weight: cfg.penalty.weight,
      source: cfg.penalty.source,
    }, `Close short put (${Math.round(m.profitPctOfMax)}% of credit captured)`);
  }
}

function applyLauraRules(group, strat, ctx, stratRules, spot, bucket, scoreRef) {
  const mr = num(ctx && ctx.mr);

  if (strat === 'CC' && stratRules.lauraBreakeven && spot != null) {
    const callK = shortCallStrikeForGroup(group);
    if (callK != null) {
      const shortCall = findShortOptionLeg(group, 'call');
      const credit = shortCall ? shortOptionCreditMetrics(shortCall)?.creditPerShare : null;
      const be = callK + (credit != null ? credit : 0);
      if (spot >= be) {
        const r = stratRules.lauraBreakeven.penalty;
        const px = formatHealthPrice(spot);
        const callTxt = formatHealthStrike(callK);
        const beTxt = formatHealthPrice(be);
        const credTxt = credit != null ? formatHealthPrice(credit) : null;
        const detail = credTxt
          ? ` (${callTxt} call + ${credTxt} credit = breakeven ${beTxt})`
          : ` (breakeven ${beTxt})`;
        pushPenalty(bucket, scoreRef, {
          penalty: r.value,
          weight: r.weight,
          source: r.source,
        }, `Price ${px} is at/above breakeven${detail} — roll if you do not want to be called away`);
      }
    }
  }

  if (strat === 'CC' && stratRules.lauraMrHoldInfo && mr != null && mr >= stratRules.lauraMrHoldInfo.mrMin.value) {
    pushNote(bucket, 'laura', 'MR is extended — hold the short call unless you want to roll', 2);
  }

  if (strat === 'SL' && stratRules.lauraBottomSignal && bottomSignalOpen(ctx, stratRules.lauraBottomSignal)) {
    const r = stratRules.lauraBottomSignal;
    pushPenalty(bucket, scoreRef, {
      penalty: r.penalty,
      weight: r.weight,
      source: r.source,
    }, 'Bottom signal — consider rolling the call down for ~30¢ on the dollar');
  }

  if (strat === 'MSL' && stratRules.lauraBottomSignal && lauraRollWindowOpenForHoldings(ctx)) {
    const r = stratRules.lauraBottomSignal;
    pushPenalty(bucket, scoreRef, {
      penalty: r.penalty,
      weight: r.weight,
      source: r.source,
    }, 'Bottom signal — roll long call down for ≤30% of width (LEAPS ~30–32%), long put down for 55–70% credit');
  }

  if (strat === 'Collar' && stratRules.lauraCapAtCall && spot != null) {
    const callK = shortCallStrikeForGroup(group);
    if (callK != null && spot >= callK) {
      const r = stratRules.lauraCapAtCall.penalty;
      const px = formatHealthPrice(spot);
      const cap = formatHealthStrike(callK);
      pushPenalty(bucket, scoreRef, {
        penalty: r.value,
        weight: r.weight,
        source: r.source,
      }, `Through the cap — price ${px} at/above ${cap} call — roll the collar forward`);
    }
  }

  applyLauraTakeProfit(group, strat, stratRules, bucket, scoreRef);
}

function applyDteRules(strat, stratRules, dte, bucket, scoreRef) {
  if (dte == null) return;
  if (stratRules.incomeDte) {
    const inc = stratRules.incomeDte;
    if (dte <= inc.actDays.value) {
      pushPenalty(bucket, scoreRef, {
        penalty: inc.actDays.penalty,
        weight: inc.actDays.weight,
        source: inc.actDays.source,
      }, `Only ${dte} days left on this income leg (app reminder)`);
    } else if (dte <= inc.watchDays.value) {
      pushPenalty(bucket, scoreRef, {
        penalty: inc.watchDays.penalty,
        weight: inc.watchDays.weight,
        source: inc.watchDays.source,
      }, `${dte} days left — income DTE reminder (not a Laura rule)`);
    }
    return;
  }
  if (stratRules.leapsDteAct) {
    const act = stratRules.leapsDteAct.actDays;
    if (dte <= act.value) {
      pushPenalty(bucket, scoreRef, {
        penalty: act.penalty,
        weight: act.weight,
        source: act.source,
      }, `LEAPS has ${dte} days left — review soon (app safety; Laura goes as far out as possible on SL)`);
    }
    return;
  }
  if (stratRules.leapsDte) {
    const lp = stratRules.leapsDte;
    if (dte <= lp.actDays.value) {
      pushPenalty(bucket, scoreRef, {
        penalty: lp.actDays.penalty,
        weight: lp.actDays.weight,
        source: lp.actDays.source,
      }, `LEAPS has ${dte} days left — review soon`);
    } else if (dte <= lp.watchDays.value) {
      pushPenalty(bucket, scoreRef, {
        penalty: lp.watchDays.penalty,
        weight: lp.watchDays.weight,
        source: lp.watchDays.source,
      }, `LEAPS approaching review window (${dte} days left)`);
    }
    return;
  }
  if (stratRules.expiryDteWatch && dte <= stratRules.expiryDteWatch.value) {
    const r = stratRules.expiryDteWatch;
    pushPenalty(bucket, scoreRef, {
      penalty: r.penalty,
      weight: r.weight,
      source: r.source,
    }, `${dte} days until expiry`);
  }
}

function applyPnlRules(pnl, bucket, scoreRef) {
  const cfg = HEALTH_RULES.shared.pnl;
  if (!pnl || pnl.costBasis == null || pnl.openPnl == null || pnl.costBasis === 0) return;
  if (pnl.openPnl >= 0) return;
  const lossPct = (-pnl.openPnl / Math.abs(pnl.costBasis)) * 100;
  if (lossPct > cfg.actLossPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.actLossPct.penalty,
      weight: cfg.actLossPct.weight,
      source: cfg.actLossPct.source,
    }, 'Trade is down more than half of its cost');
  } else if (lossPct > cfg.watchLossPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.watchLossPct.penalty,
      weight: cfg.watchLossPct.weight,
      source: cfg.watchLossPct.source,
    }, 'Trade is losing versus its cost basis');
  }
}

function applyNoAlertsRule(activeCount, bucket, scoreRef) {
  if (activeCount > 0) return;
  const r = HEALTH_RULES.shared.noAlerts;
  pushPenalty(bucket, scoreRef, {
    penalty: r.penalty,
    weight: r.weight,
    source: r.source,
  }, 'No alerts set');
}

/**
 * @param {object} group
 * @param {object} ctx - { underlyingPrice, mr, dte?, now?, alerts?, buyDivConfirmed? }
 */
export function scoreHoldingHealth(group, ctx) {
  const strat = (group && group.strategy) || 'Other';
  const stratRules = HEALTH_RULES[strat] || HEALTH_RULES.Other;
  if (stratRules.pnlOnly?.value) {
    return scoreSimplePnlHealth(group, ctx, strat);
  }

  const scoreRef = { score: 100 };
  /** @type {Array<{ w: number, text: string }>} */
  const bucket = [];

  const spot = normalizeUnderlyingPrice(ctx && ctx.underlyingPrice);
  const needsSpot = stratRules.usesPutCushion?.value || stratRules.usesCallDistance?.value
    || strat === 'Collar' || stratRules.lauraBreakeven;
  if (needsSpot && spot == null) {
    bucket.push({
      w: HEALTH_RULES.shared.priceMissing.weight,
      source: 'app',
      kind: 'app',
      text: formatReason(HEALTH_RULES.shared.priceMissing.source, 'Price data unavailable'),
    });
  }

  applyPutCushionRules(group, spot, stratRules, bucket, scoreRef);
  applyCallDistanceRules(group, spot, stratRules, bucket, scoreRef);

  const dte = ctx && ctx.dte != null
    ? ctx.dte
    : daysToExpiry(group.expiry, ctx && ctx.now);
  applyDteRules(strat, stratRules, dte, bucket, scoreRef);

  applyPnlRules(summarizeGroupPnl(group), bucket, scoreRef);
  applyLauraRules(group, strat, ctx, stratRules, spot, bucket, scoreRef);

  const alerts = (ctx && ctx.alerts) || [];
  applyNoAlertsRule(countActiveAlertsForGroup(group, alerts), bucket, scoreRef);

  const score = Math.max(0, Math.min(100, scoreRef.score));
  bucket.sort((a, b) => b.w - a.w);
  const lines = buildHealthDisplayLines(group, ctx, bucket);
  const scored = {
    score,
    level: levelFromHealthScore(score),
    reasons: bucket.map((r) => r.text),
    lauraLine: lines.lauraLine,
    safetyLine: lines.safetyLine,
    mrGauge: gaugeFromCtx(ctx),
  };
  scored.level = resolveHoldingHealthLevel(group, ctx, scored);
  return scored;
}

export function stripHealthReasonPrefix(text) {
  if (!text) return '';
  if (text.startsWith('Laura rule — ')) return text.slice('Laura rule — '.length);
  if (text.startsWith('Safety net (app) — ')) return text.slice('Safety net (app) — '.length);
  return text;
}

/** Header status tag for My Holdings cards (same `level` as summary counts). */
export function holdingHealthCardStatus(health) {
  if (!health || health.ungraded) return null;
  if (health.level === 'good') return null;
  const score = Math.round(health.score);
  const detail = stripHealthReasonPrefix((health.reasons && health.reasons[0]) || '');
  if (health.level === 'at_risk') {
    const wait = holdingAtRiskRollWaitSuffix();
    const reasonLine = detail
      ? `Health ${score}/100 — ${detail}; ${wait}`
      : `Health ${score}/100 — ${wait}`;
    return { level: 'at_risk', label: 'AT RISK — wait for roll window', reasonLine };
  }
  const label = health.level === 'act' ? 'NEEDS ACTION' : 'WATCH';
  const reasonLine = detail ? `Health ${score}/100 — ${detail}` : `Health ${score}/100`;
  return { level: health.level, label, reasonLine };
}

/** @param {Array<{ level: string, symbol: string, scrollId: string }>} entries */
export function collectHoldingsHealthSummary(entries) {
  const buckets = { act: [], at_risk: [], watch: [], good: [] };
  for (const e of entries || []) {
    const row = {
      symbol: String(e.symbol || '?').toUpperCase(),
      scrollId: e.scrollId || '',
      level: e.level,
    };
    if (e.level === 'act') buckets.act.push(row);
    else if (e.level === 'at_risk') buckets.at_risk.push(row);
    else if (e.level === 'watch') buckets.watch.push(row);
    else buckets.good.push(row);
  }
  return {
    counts: {
      act: buckets.act.length,
      at_risk: buckets.at_risk.length,
      watch: buckets.watch.length,
      good: buckets.good.length,
    },
    buckets,
  };
}

function gaugeFromCtx(ctx) {
  let resolved = (ctx && ctx.mrResolved) || null;
  if (!resolved && ctx && ctx.mr != null) {
    resolved = { value: ctx.mr, updatedAt: ctx.mrUpdatedAt || null };
  }
  if (!resolved) resolved = { value: null, updatedAt: null };
  return buildMrGaugeModel(resolved, ctx && ctx.now);
}

/** @param {Array<{ kind?: string, source?: string, text: string }>} bucket */
export function buildLauraVerdictLine(group, ctx, bucket) {
  const strat = (group && group.strategy) || 'Other';
  const lauraHits = (bucket || []).filter((b) => b.kind === 'laura' || b.source === 'laura');
  if (lauraHits.length) {
    const raw = stripHealthReasonPrefix(lauraHits[0].text);
    if (/Take profit/.test(raw)) {
      const pctM = raw.match(/(\d+)%/);
      return `Laura: Take profit (${pctM ? pctM[1] : '80+'})`;
    }
    if (/Bottom signal/.test(raw)) {
      if (strat === 'MSL') return 'Laura: Bottom signal — roll long call down for ≤30% of width';
      return 'Laura: Bottom signal — consider rolling call down ≤ 30¢ on the dollar';
    }
    if (/breakeven/i.test(raw)) return 'Laura: At/above breakeven — roll if you do not want assignment';
    if (/Through the cap/.test(raw)) return 'Laura: Through the cap — roll the collar forward';
    if (/Close short put/.test(raw)) return 'Laura: Close short put — worth 10–20% of credit';
    if (/hold the short call/i.test(raw)) return 'Laura: Hold — MR extended';
    return `Laura: ${raw.replace(/\s*\(Laura\)\s*$/i, '').trim()}`;
  }
  if (strat === 'MSL' || strat === 'SL') return 'Laura: Hold — no bottom signal';
  if (strat === 'CSP') return 'Laura: Hold — no roll trigger';
  if (strat === 'CC') return 'Laura: Hold — short call OK';
  if (strat === 'Collar') return 'Laura: Hold — cap OK';
  return 'Laura: Hold';
}

export function buildSafetyNetLine(bucket) {
  const safety = (bucket || []).filter((b) => b.kind === 'app' || b.source === 'app');
  if (!safety.length) return null;
  const top = stripHealthReasonPrefix(safety[0].text);
  if (top === 'No alerts set') return null;
  return `Safety net: ${top}`;
}

export function buildHealthDisplayLines(group, ctx, bucket) {
  return {
    lauraLine: buildLauraVerdictLine(group, ctx, bucket),
    safetyLine: buildSafetyNetLine(bucket),
  };
}

function scoreSimplePnlHealth(group, ctx, strat) {
  const scoreRef = { score: 100 };
  const bucket = [];
  applyPnlRules(summarizeGroupPnl(group), bucket, scoreRef);

  const alerts = (ctx && ctx.alerts) || [];
  const leg = (group.legs || [])[0];
  const pos = leg && leg.position ? Object.assign({}, leg.position, { units: leg.units }) : null;
  const active = pos ? countActiveAlertsForPosition(pos, alerts) : 0;
  if (!pos && strat === 'Other') applyNoAlertsRule(0, bucket, scoreRef);
  else applyNoAlertsRule(active, bucket, scoreRef);

  const score = Math.max(0, Math.min(100, scoreRef.score));
  bucket.sort((a, b) => b.w - a.w);
  const pseudo = { strategy: strat, legs: group.legs || [] };
  const lines = buildHealthDisplayLines(pseudo, ctx, bucket);
  return {
    score,
    level: levelFromHealthScore(score),
    reasons: bucket.map((r) => r.text),
    lauraLine: lines.lauraLine,
    safetyLine: lines.safetyLine,
    mrGauge: gaugeFromCtx(ctx),
  };
}

export function scorePositionHealth(position, ctx) {
  const typ = position && position.type;
  if (typ === 'stock') {
    const sym = normalizeMrTicker(position.symbol);
    const mrResolved = (ctx && ctx.mrResolved) || resolveHoldingsMr(sym, {
      ethMr: ctx && ctx.ethMr,
      apiSignal: ctx && ctx.mrApiSignal,
    });
    return buildUngradedStockShareHealth(sym, mrResolved, ctx && ctx.now);
  }
  const pseudo = {
    strategy: 'Other',
    symbol: position.symbol,
    legs: [{ position, units: position.units != null ? position.units : position.qty }],
  };
  return scoreSimplePnlHealth(pseudo, ctx, pseudo.strategy);
}