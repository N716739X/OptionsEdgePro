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
  mslRollWindowOpen,
} from './holding-manage.mjs';
import { daysToExpiry } from './snaptrade-holdings.mjs';
import { countActiveAlertsForGroup, countActiveAlertsForPosition } from './holding-alert-display.mjs';

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** @typedef {'laura'|'app'} HealthRuleSource */

/**
 * All scoring thresholds — swap Laura numbers here without touching logic.
 * `source` tags each entry for docs and reason labels (Laura rule vs Safety net).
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
    lauraMrMax: { value: -2, penalty: 18, weight: 55, source: 'laura' },
    incomeDte: {
      watchDays: { value: 21, penalty: 18, weight: 40, source: 'app' },
      actDays: { value: 7, penalty: 35, weight: 85, source: 'app' },
    },
    usesPutCushion: { value: true, source: 'app' },
  },
  CC: {
    lauraMrMin: { value: 2, penalty: 18, weight: 55, source: 'laura' },
    incomeDte: {
      watchDays: { value: 21, penalty: 18, weight: 40, source: 'app' },
      actDays: { value: 7, penalty: 35, weight: 85, source: 'app' },
    },
    usesCallDistance: { value: true, source: 'app' },
  },
  SL: {
    leapsDte: {
      watchDays: { value: 120, penalty: 18, weight: 38, source: 'app' },
      actDays: { value: 90, penalty: 35, weight: 80, source: 'app' },
    },
    usesPutCushion: { value: true, source: 'app' },
  },
  MSL: {
    lauraRollWindow: {
      mrMax: { value: -2, source: 'laura' },
      honorsBuyDivergence: { value: true, source: 'laura' },
      penalty: { value: 20, weight: 58, source: 'laura' },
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

export const HEALTH_LEVEL_RANK = { act: 0, watch: 1, good: 2 };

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

function reasonTag(source) {
  return source === 'laura' ? 'Laura rule' : 'Safety net (app)';
}

function formatReason(source, text) {
  return `${reasonTag(source)} — ${text}`;
}

function pushPenalty(bucket, scoreRef, rule, text) {
  scoreRef.score -= rule.penalty;
  bucket.push({
    w: rule.weight,
    text: formatReason(rule.source, text),
  });
}

function applyPutCushionRules(group, spot, stratRules, bucket, scoreRef) {
  if (!stratRules.usesPutCushion?.value) return;
  const cfg = HEALTH_RULES.shared.putCushion;
  const putK = putCushionStrikeForGroup(group);
  if (putK == null || spot == null) return;
  if (spot < putK) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.belowStrikePenalty.value,
      weight: cfg.belowStrikePenalty.weight,
      source: cfg.belowStrikePenalty.source,
    }, 'Price is below your put strike');
    return;
  }
  const cush = cushionAboveStrike(spot, putK);
  if (!cush) return;
  if (cush.pct < cfg.watchMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.actPenalty.value,
      weight: cfg.actPenalty.weight,
      source: cfg.actPenalty.source,
    }, 'Very little room above your put strike');
  } else if (cush.pct < cfg.goodMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.watchPenalty.value,
      weight: cfg.watchPenalty.weight,
      source: cfg.watchPenalty.source,
    }, 'Getting close to your put strike');
  }
}

function applyCallDistanceRules(group, spot, stratRules, bucket, scoreRef) {
  if (!stratRules.usesCallDistance?.value) return;
  const cfg = HEALTH_RULES.shared.callDistance;
  const callK = shortCallStrikeForGroup(group);
  if (callK == null || spot == null) return;
  if (spot > callK) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.aboveStrikePenalty.value,
      weight: cfg.aboveStrikePenalty.weight,
      source: cfg.aboveStrikePenalty.source,
    }, 'Price is above your call strike');
    return;
  }
  const dist = distanceBelowStrike(spot, callK);
  if (!dist) return;
  if (dist.pct < cfg.watchMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.actPenalty.value,
      weight: cfg.actPenalty.weight,
      source: cfg.actPenalty.source,
    }, 'Price is very close to your call strike');
  } else if (dist.pct < cfg.goodMinPct.value) {
    pushPenalty(bucket, scoreRef, {
      penalty: cfg.watchPenalty.value,
      weight: cfg.watchPenalty.weight,
      source: cfg.watchPenalty.source,
    }, 'Price is moving toward your call strike');
  }
}

function applyLauraRules(group, strat, ctx, stratRules, spot, bucket, scoreRef) {
  const mr = num(ctx && ctx.mr);
  if (strat === 'CSP' && stratRules.lauraMrMax && mr != null && mr <= stratRules.lauraMrMax.value) {
    const r = stratRules.lauraMrMax;
    pushPenalty(bucket, scoreRef, {
      penalty: r.penalty,
      weight: r.weight,
      source: r.source,
    }, 'MR is at or below −2 (Laura income / roll signal)');
  }
  if (strat === 'CC' && stratRules.lauraMrMin && mr != null && mr >= stratRules.lauraMrMin.value) {
    const r = stratRules.lauraMrMin;
    pushPenalty(bucket, scoreRef, {
      penalty: r.penalty,
      weight: r.weight,
      source: r.source,
    }, 'MR is at or above +2 (Laura covered-call signal)');
  }
  if (strat === 'MSL' && stratRules.lauraRollWindow) {
    const rw = stratRules.lauraRollWindow;
    if (mslRollWindowOpen(ctx)) {
      pushPenalty(bucket, scoreRef, {
        penalty: rw.penalty.value,
        weight: rw.penalty.weight,
        source: rw.penalty.source,
      }, 'Roll window is open (4H MR ≤ −2 or buy divergence — Laura’s only MSL roll trigger)');
    }
  }
  if (strat === 'Collar' && stratRules.lauraCapAtCall && spot != null) {
    const callK = shortCallStrikeForGroup(group);
    if (callK != null && spot >= callK) {
      const r = stratRules.lauraCapAtCall.penalty;
      pushPenalty(bucket, scoreRef, {
        penalty: r.value,
        weight: r.weight,
        source: r.source,
      }, 'Price is at or above your collar cap — roll forward per Laura');
    }
  }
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
      }, `Only ${dte} days left on this income leg`);
    } else if (dte <= inc.watchDays.value) {
      pushPenalty(bucket, scoreRef, {
        penalty: inc.watchDays.penalty,
        weight: inc.watchDays.weight,
        source: inc.watchDays.source,
      }, `${dte} days left — usual roll or close window`);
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
      }, strat === 'SL'
        ? `LEAPS has ${dte} days left — review soon (no Laura SL roll rule in app yet)`
        : `LEAPS has ${dte} days left — review soon`);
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

  const spot = num(ctx && ctx.underlyingPrice);
  const needsSpot = stratRules.usesPutCushion?.value || stratRules.usesCallDistance?.value
    || strat === 'Collar';
  if (needsSpot && spot == null) {
    bucket.push({
      w: HEALTH_RULES.shared.priceMissing.weight,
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
  return { score, level: levelFromHealthScore(score), reasons: bucket.map((r) => r.text) };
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
  return { score, level: levelFromHealthScore(score), reasons: bucket.map((r) => r.text) };
}

export function scorePositionHealth(position, ctx) {
  const typ = position && position.type;
  const pseudo = {
    strategy: typ === 'stock' ? 'Stock' : 'Other',
    symbol: position.symbol,
    legs: [{ position, units: position.units != null ? position.units : position.qty }],
  };
  return scoreSimplePnlHealth(pseudo, ctx, pseudo.strategy);
}