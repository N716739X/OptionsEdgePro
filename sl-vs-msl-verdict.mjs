/**
 * Plain-language verdict for the SL vs MSL initial-trade comparison tab.
 *
 * Primary (Laura): bottom confidence — SL only when ~90–95% sure the bottom is in (MM104/MM83/MM82);
 * otherwise lean MSL for defined risk and levers. Secondary: cost, MSL risk vs SL risk, margin,
 * realistic −20%/−30% P&amp;L (#198), crossover at expiry.
 */

import {
  computeBottomConfidence,
  buildBottomConfidenceHeadline,
  mrReadingKnown,
  sma200Known,
  riskVsSlBand,
  LAURA_MARGIN_BULLET,
  LAURA_BOTTOM_MSL_RULE_BULLET,
  RISK_VS_SL_GOAL_PCT,
  assertVerdictHeadlineOk,
} from './sl-vs-msl-laura.mjs';

export { assertVerdictHeadlineOk };

export const SVS_MAX_VERDICT_BULLETS = 4;

export const EXTRA_COST_RATIO_MSL = 0.4;
export const EXTRA_COST_RATIO_SL = 0.55;
export const BE_WORSE_PCT = 5;
export const SL_MARGIN_HIGH = 8000;
export const MARGIN_RATIO = 1.35;
export const MIN_LOSS_RED_PCT = 15;
export const CLOSE_SCORE_GAP = 1;
export const HIGH_UPFRONT_MULT = 2.5;
export const BIG_LOSS_SAVE_PCT = 25;
export const BIG_MARGIN_SAVE = 3000;

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function fmtMoney(n, digits = 0) {
  const x = num(n);
  if (x == null) return '—';
  const abs = Math.abs(x);
  const s = abs.toLocaleString('en-US', {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
  return (x < 0 ? '−$' : '$') + s;
}

function fmtStrikeShort(k) {
  const n = num(k);
  if (n == null) return '—';
  return Math.abs(n - Math.round(n)) < 0.001 ? String(Math.round(n)) : n.toFixed(2);
}

/** SL P/L at expiry for 1 contract ($). */
export function expiryPnlSl100(breakeven, spotAtExpiry) {
  const be = num(breakeven);
  const s = num(spotAtExpiry);
  if (be == null || s == null) return null;
  return (s - be) * 100;
}

/** MSL P/L at expiry for 1 contract ($). */
export function expiryPnlMsl100(leg, spotAtExpiry) {
  const s = num(spotAtExpiry);
  const callK = num(leg?.callStrike);
  const sold = num(leg?.soldPutStrike);
  const bought = num(leg?.boughtPutStrike);
  const debit = num(leg?.netDebitPerShare);
  if (s == null || callK == null || sold == null || bought == null || debit == null) return null;
  return (
    (Math.max(s - callK, 0) -
      Math.max(sold - s, 0) +
      Math.max(bought - s, 0) -
      debit) *
    100
  );
}

export function formatCrossoverBullet(ticker, crossoverPrice, crossoverMovePct) {
  const sym = ticker ? String(ticker).toUpperCase() : 'the stock';
  const px = num(crossoverPrice);
  const pct = num(crossoverMovePct);
  if (px == null) return null;
  const pctPart =
    pct != null
      ? ` (${pct >= 0 ? '+' : ''}${pct.toFixed(0)}%)`
      : '';
  return `MSL only loses less than the SL if ${sym} falls below $${fmtStrikeShort(px)}${pctPart} at expiry.`;
}

function joinClauses(parts, { lastJoin = 'and' } = {}) {
  const p = parts.filter(Boolean);
  if (!p.length) return '';
  if (p.length === 1) return p[0];
  if (p.length === 2) return `${p[0]} ${lastJoin} ${p[1]}`;
  return `${p.slice(0, -1).join(', ')}, ${lastJoin} ${p[p.length - 1]}`;
}

function buildPriorityCostBullet({
  costMultiple,
  lossSaved,
  extraCost,
  extraCostRatio,
}) {
  const mult =
    costMultiple != null && costMultiple >= 1.2
      ? `MSL costs ${costMultiple.toFixed(1)}× the SL upfront`
      : null;
  const saved =
    lossSaved != null && lossSaved > 0 ? `saves ${fmtMoney(lossSaved)} at max loss` : null;

  if (mult && saved) return `${mult} but ${saved}.`;
  if (mult) return `${mult}.`;
  if (saved && extraCost != null && extraCost > 0) {
    const ratioNote =
      extraCostRatio != null && extraCostRatio <= EXTRA_COST_RATIO_MSL
        ? ' (app rule of thumb: extra cost ≤ ~40% of max-loss saved)'
        : '';
    return `MSL ${saved} for ${fmtMoney(extraCost)} extra debit${ratioNote}.`;
  }
  if (
    extraCost != null &&
    extraCost > 0 &&
    lossSaved != null &&
    lossSaved > 0 &&
    extraCostRatio != null &&
    extraCostRatio > EXTRA_COST_RATIO_SL
  ) {
    return `MSL charges ${fmtMoney(extraCost)} more upfront for only ${fmtMoney(lossSaved)} less max loss.`;
  }
  if (saved) return `MSL ${saved}.`;
  return null;
}

function pickVerdictBullets({
  bottom,
  lauraLead,
  mslMeetsLaura,
  crossoverBullet,
  costMultiple,
  lossSaved,
  extraCost,
  extraCostRatio,
}) {
  const bullets = [];
  if (mslMeetsLaura === false) {
    bullets.push(
      'Laura would likely wait or resize strikes when credit/width does not clear (MM82).',
    );
  } else if (bottom.waitChase && lauraLead.lauraBullets?.[0]) {
    bullets.push(lauraLead.lauraBullets[0]);
  } else {
    bullets.push(LAURA_BOTTOM_MSL_RULE_BULLET);
  }
  bullets.push(LAURA_MARGIN_BULLET);
  if (crossoverBullet) bullets.push(crossoverBullet);
  const costB = buildPriorityCostBullet({
    costMultiple,
    lossSaved,
    extraCost,
    extraCostRatio,
  });
  if (costB) bullets.push(costB);
  return bullets.filter(Boolean).slice(0, SVS_MAX_VERDICT_BULLETS);
}

/** @param {string} text */
export function assertVerdictGrammarOk(text) {
  if (!text) return true;
  const bad = /\bbut\s+and\b/i.test(text) || /\band\s+and\b/i.test(text);
  return !bad;
}

/**
 * @param {object} input — costs, risk, margin, optional pnlSlAt20/30, pnlMslAt20/30, crossover, costMultiple, ticker
 */
export function computeSlVsMslVerdict(input) {
  const slCost = num(input.slNetDebit100);
  const mslCost = num(input.mslNetDebit100);
  const slMax = num(input.slMaxLoss100);
  const mslMax = num(input.mslMaxLoss100);
  const slBe = num(input.slBreakeven);
  const mslBe = num(input.mslBreakeven);
  const slMargin = num(input.slMargin100);
  const mslMargin = num(input.mslMargin100);
  const pnlSlM20 = num(input.pnlSlAt20);
  const pnlMslM20 = num(input.pnlMslAt20);
  const pnlSlM30 = num(input.pnlSlAt30);
  const pnlMslM30 = num(input.pnlMslAt30);
  const crossoverPrice = num(input.crossoverPrice);
  const crossoverMovePct = num(input.crossoverMovePct);
  const costMultiple = num(input.costMultiple);
  const ticker = input.ticker ? String(input.ticker) : '';

  const footer = 'Educational tool — Not advice.';

  if (slCost == null && mslCost == null) {
    return {
      winner: 'incomplete',
      headline: 'Need net debit for both structures',
      summaryLine: 'Add leg prices or pick another expiry to compare upfront cost.',
      bullets: [],
      footer,
      detailParagraph: '',
    };
  }

  const extraCost =
    slCost != null && mslCost != null ? mslCost - slCost : null;
  const lossSaved =
    slMax != null && mslMax != null ? slMax - mslMax : null;
  const lossRedPct =
    slMax != null && slMax > 0 && lossSaved != null
      ? (lossSaved / slMax) * 100
      : null;
  const extraCostRatio =
    extraCost != null && lossSaved != null && lossSaved > 0
      ? extraCost / lossSaved
      : null;
  const beDiffPct =
    slBe != null && slBe > 0 && mslBe != null
      ? ((mslBe - slBe) / slBe) * 100
      : null;
  const beWorse = beDiffPct != null && beDiffPct > BE_WORSE_PCT;
  const slMarginHigh =
    slMargin != null &&
    (slMargin >= SL_MARGIN_HIGH ||
      (mslMargin != null && mslMargin > 0 && slMargin >= MARGIN_RATIO * mslMargin));
  const marginSaved =
    slMargin != null && mslMargin != null ? slMargin - mslMargin : null;

  const mslLosesMoreAtModerateDrop =
    pnlSlM20 != null &&
    pnlMslM20 != null &&
    pnlSlM30 != null &&
    pnlMslM30 != null &&
    pnlMslM20 < pnlSlM20 &&
    pnlMslM30 < pnlSlM30;

  const crossoverBullet = formatCrossoverBullet(
    ticker,
    crossoverPrice,
    crossoverMovePct,
  );

  let mslScore = 0;
  let slScore = 0;

  if (mslLosesMoreAtModerateDrop) {
    slScore += 3;
  }

  if (costMultiple != null && costMultiple >= HIGH_UPFRONT_MULT) {
    slScore += 2;
  }

  if (extraCostRatio != null && lossSaved > 0) {
    if (extraCostRatio <= EXTRA_COST_RATIO_MSL) {
      mslScore += 3;
    } else if (extraCostRatio > EXTRA_COST_RATIO_SL) {
      slScore += 3;
    } else {
      slScore += 1;
      mslScore += 1;
    }
  }

  if (lossRedPct != null && lossRedPct >= MIN_LOSS_RED_PCT) {
    mslScore += 1;
  } else if (lossRedPct != null && lossRedPct < MIN_LOSS_RED_PCT && lossRedPct > 0) {
    slScore += 1;
  }

  if (beDiffPct != null && beDiffPct <= BE_WORSE_PCT && beDiffPct > 0) {
    mslScore += 1;
  } else if (beDiffPct != null && beDiffPct > BE_WORSE_PCT && beDiffPct <= 10) {
    slScore += 1;
  }

  if (
    slMarginHigh &&
    lossRedPct != null &&
    lossRedPct >= MIN_LOSS_RED_PCT &&
    (extraCostRatio == null || extraCostRatio <= EXTRA_COST_RATIO_MSL)
  ) {
    mslScore += 2;
  } else if (marginSaved != null && marginSaved > 500 && mslMargin != null) {
    mslScore += 1;
  }

  const riskVsSl = riskVsSlBand(mslMax, slMax);
  if (riskVsSl.pct != null) {
    if (riskVsSl.pct > RISK_VS_SL_GOAL_PCT) {
      slScore += 1;
    } else {
      mslScore += 1;
    }
  }

  if (input.mslMeetsLaura === false) {
    slScore += 2;
  }

  let winner = 'close';
  if (Math.abs(mslScore - slScore) > CLOSE_SCORE_GAP) {
    winner = mslScore > slScore ? 'msl' : 'sl';
  }

  const bigTailAndMargin =
    lossRedPct != null &&
    lossRedPct >= BIG_LOSS_SAVE_PCT &&
    marginSaved != null &&
    marginSaved >= BIG_MARGIN_SAVE;

  if (mslLosesMoreAtModerateDrop && winner === 'msl') {
    winner = bigTailAndMargin ? 'close' : 'sl';
  }

  const mrKnown =
    input.mrKnown !== undefined
      ? !!input.mrKnown
      : mrReadingKnown(input.mr ?? input.meanRev, { stale: !!input.mrStale });
  const bottom = computeBottomConfidence({
    mr: input.mr ?? input.meanRev,
    mrKnown,
    mrStale: !!input.mrStale,
    price: num(input.price),
    sma200: num(input.sma200),
    support: num(input.support),
    buyDivergence: !!input.buyDivergence,
  });
  const lauraLead = buildBottomConfidenceHeadline(
    bottom,
    ticker,
    num(input.price),
    num(input.sma200),
  );

  if (bottom.waitChase) {
    winner = 'wait';
  } else if (bottom.slEligible) {
    slScore += 2;
    if (Math.abs(mslScore - slScore) > CLOSE_SCORE_GAP) {
      winner = mslScore > slScore ? 'msl' : 'sl';
    } else winner = 'close';
    if (mslLosesMoreAtModerateDrop && winner === 'msl') {
      winner = bigTailAndMargin ? 'close' : 'sl';
    }
  } else if (bottom.leanMsl && winner === 'msl' && mslLosesMoreAtModerateDrop) {
    winner = 'sl';
  }

  let headlineTitle = lauraLead.title;
  let headlineTagline = lauraLead.tagline;
  let summaryLine = lauraLead.summaryLine || '';

  if (input.mslMeetsLaura === false && !bottom.waitChase) {
    headlineTitle = 'MSL doesn\'t meet Laura\'s criteria here';
    headlineTagline =
      'Put-spread credit or width failed Course 301 MSL gates — compare for education only.';
  }

  if (!assertVerdictHeadlineOk(headlineTitle, headlineTagline)) {
    headlineTagline = headlineTagline.replace(/\s*\([^)]*\)/g, '').replace(/\s+/g, ' ').trim();
  }

  const headline = `${headlineTitle} — ${headlineTagline}`;

  if (!assertVerdictGrammarOk(summaryLine)) {
    summaryLine = summaryLine.replace(/\bbut\s+and\b/gi, 'and');
  }

  const showBulletsFinal = pickVerdictBullets({
    bottom,
    lauraLead,
    mslMeetsLaura: input.mslMeetsLaura,
    crossoverBullet,
    costMultiple,
    lossSaved,
    extraCost,
    extraCostRatio,
  });

  const detailParagraph = formatSlVsMslDetailParagraph({
    winner,
    ticker,
    mslMax,
    slMax,
    lossRedPct,
    lossSaved,
    beDiffPct,
    beWithin10: beDiffPct != null && beDiffPct <= 10,
    mslBeAboveSl: mslBe != null && slBe != null && mslBe >= slBe,
    costMultiple,
    crossoverPrice,
    crossoverMovePct,
    mslLosesMoreAtModerateDrop,
    bigTailAndMargin,
    mrKnown: bottom.mrKnown,
    sma200Known: bottom.sma200Known,
    bottomLevel: bottom.level,
  });

  return {
    winner,
    headline,
    headlineTitle,
    headlineTagline,
    summaryLine,
    bullets: showBulletsFinal,
    footer,
    detailParagraph,
    bottomConfidence: bottom,
    riskVsSlPct: riskVsSl.pct,
    debug: { mslScore, slScore, extraCostRatio, lossRedPct, beDiffPct, mslLosesMoreAtModerateDrop },
  };
}

export function formatSlVsMslDetailParagraph(m) {
  const winner = m.winner;
  const sym = m.ticker ? String(m.ticker).toUpperCase() : 'This name';
  const parts = [];
  if (m.mrKnown === false) {
    parts.push(
      `MR is not set yet on ${sym} — timing is unknown until a TradingView or manual reading lands (Laura wants about −2 for buy-side entries).`,
    );
  }
  if (m.sma200Known === false) {
    parts.push(
      `${sym} is too new for a 200-day average; weigh support and price action until enough daily history builds.`,
    );
  }
  if (m.mslMax != null && m.slMax != null) {
    parts.push(
      `Worst-case at expiry: MSL about ${fmtMoney(m.mslMax)} vs SL ${fmtMoney(m.slMax)}${
        m.lossRedPct != null
          ? ` (~${Math.round(m.lossRedPct)}% less capital at risk${m.lossSaved != null ? `, ${fmtMoney(m.lossSaved)} less` : ''})`
          : ''
      }.`,
    );
  }
  if (m.mslLosesMoreAtModerateDrop) {
    parts.push(
      'On −20% / −30% spot moves, the MSL typically loses more than the SL before the tail cap helps.',
    );
  }
  if (m.crossoverPrice != null) {
    const pct =
      m.crossoverMovePct != null
        ? ` (${m.crossoverMovePct >= 0 ? '+' : ''}${m.crossoverMovePct.toFixed(0)}% vs spot)`
        : '';
    parts.push(
      `The MSL only loses less than the SL below about $${fmtStrikeShort(m.crossoverPrice)}${pct}.`,
    );
  }
  if (m.costMultiple != null && m.costMultiple >= 1.2) {
    parts.push(`Upfront debit is about ${m.costMultiple.toFixed(1)}× the SL.`);
  }
  if (winner === 'wait') {
    parts.push(
      'Net: wait for MR and structure to align before opening a new SL or MSL (MM83/MM104).',
    );
  } else if (winner === 'msl') {
    parts.push(
      'Net: without a confirmed bottom, Laura\'s MSL gives defined risk and roll levers; tail cap matters if you expect a deep crash more than a moderate dip.',
    );
  } else if (winner === 'sl') {
    parts.push(
      'Net: with bottom confidence high enough for an SL, simpler entry and moderate-drop P/L can beat paying extra MSL debit unless you need the cap.',
    );
  } else {
    parts.push(
      'Net: align structure choice with bottom confidence first, then margin, MSL-vs-SL risk ratio, and your dip scenario.',
    );
  }
  return parts.join(' ');
}