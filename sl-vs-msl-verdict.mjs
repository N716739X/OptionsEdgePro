/**
 * Plain-language verdict for the SL vs MSL initial-trade comparison tab.
 *
 * Scoring rules (documented constants below):
 * 1. **Max-loss trade-off** — extraCostRatio vs max-loss saved (~40% rule).
 * 2. **Breakeven** — favor SL when MSL breakeven > BE_WORSE_PCT % above SL.
 * 3. **Margin** — favor MSL when SL margin is large and protection is fairly priced.
 * 4. **Realistic drawdowns** — at -20% and -30% spot moves, if MSL P/L is worse than SL,
 *    the verdict cannot be "MSL is better" (close call if tail-risk/margin savings are large, else SL).
 * 5. **Crossover** — always surface the price where MSL starts losing less than SL at expiry.
 */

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

/** @param {string} text */
export function assertVerdictGrammarOk(text) {
  if (!text) return true;
  const bad = /\bbut\s+and\b/i.test(text) || /\band\s+and\b/i.test(text);
  return !bad;
}

function buildMslSummary({ extraCost, mslMax, slMax, marginSaved }) {
  const lead = [];
  if (extraCost != null && extraCost > 0) {
    lead.push(`costs ${fmtMoney(extraCost)} more upfront`);
  } else if (extraCost != null && extraCost < 0) {
    lead.push(`costs ${fmtMoney(Math.abs(extraCost))} less upfront`);
  }
  const tail = [];
  if (mslMax != null && slMax != null) {
    tail.push(
      `caps your worst-case loss at ${fmtMoney(mslMax)} vs ${fmtMoney(slMax)} for the SL`,
    );
  }
  if (marginSaved != null && marginSaved > 0) {
    tail.push('uses less margin');
  }
  if (!lead.length && !tail.length) return 'Risk/cost trade-off favors the capped MSL structure.';
  if (lead.length && tail.length) {
    return `${lead[0]} but ${joinClauses(tail)}.`;
  }
  return `${joinClauses(lead.concat(tail))}.`;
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
  const bullets = [];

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
  if (crossoverBullet) bullets.push(crossoverBullet);

  let mslScore = 0;
  let slScore = 0;

  if (mslLosesMoreAtModerateDrop) {
    slScore += 3;
    bullets.push(
      'At about −20% and −30% spot moves, the MSL loses more than the SL at expiry — the extra debit hurts before the tail cap matters.',
    );
  }

  if (costMultiple != null && costMultiple >= HIGH_UPFRONT_MULT) {
    slScore += 2;
    bullets.push(
      `MSL costs ${costMultiple.toFixed(1)}× the SL upfront — you pay much more before protection shows up.`,
    );
  }

  if (extraCostRatio != null && lossSaved > 0) {
    if (extraCostRatio <= EXTRA_COST_RATIO_MSL) {
      mslScore += 3;
      bullets.push(
        `MSL saves ${fmtMoney(lossSaved)} at max loss for ${fmtMoney(extraCost)} extra debit (${extraCostRatio <= 0.2 ? 'efficient' : 'within'} the ~40% premium-for-protection rule).`,
      );
    } else if (extraCostRatio > EXTRA_COST_RATIO_SL) {
      slScore += 3;
      bullets.push(
        `MSL premium is high: ${fmtMoney(extraCost)} extra buys only ${fmtMoney(lossSaved)} less max loss (${Math.round(extraCostRatio * 100)}% of savings).`,
      );
    } else {
      slScore += 1;
      mslScore += 1;
      bullets.push(
        `Protection premium is in the gray zone (~${Math.round(extraCostRatio * 100)}% of max-loss saved) — neither side dominates on cost alone.`,
      );
    }
  }

  if (lossRedPct != null && lossRedPct >= MIN_LOSS_RED_PCT) {
    mslScore += 1;
  } else if (lossRedPct != null && lossRedPct < MIN_LOSS_RED_PCT && lossRedPct > 0) {
    slScore += 1;
    bullets.push('Max-loss gap between the two is small — harder to justify MSL complexity.');
  }

  if (beWorse) {
    slScore += 2;
    bullets.push(
      `MSL breakeven is ${beDiffPct.toFixed(1)}% above the SL — you need more upside before the trade pays.`,
    );
  } else if (beDiffPct != null && Math.abs(beDiffPct) <= BE_WORSE_PCT) {
    mslScore += 1;
    if (beDiffPct > 0) {
      bullets.push(
        `Breakevens are close (MSL only ${beDiffPct.toFixed(1)}% higher) — protection may be cheap enough.`,
      );
    }
  }

  if (
    slMarginHigh &&
    lossRedPct != null &&
    lossRedPct >= MIN_LOSS_RED_PCT &&
    (extraCostRatio == null || extraCostRatio <= EXTRA_COST_RATIO_MSL)
  ) {
    mslScore += 2;
    bullets.push(
      `SL ties up about ${fmtMoney(slMargin)} margin vs ${fmtMoney(mslMargin)} on the MSL spread${
        marginSaved != null && marginSaved > 0
          ? ` (${fmtMoney(marginSaved)} less buying power)`
          : ''
      }.`,
    );
  } else if (marginSaved != null && marginSaved > 500 && mslMargin != null) {
    mslScore += 1;
  }

  if (slMax == null || mslMax == null) {
    bullets.push('Max loss not available for one side — treat risk numbers as estimates.');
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

  const uniqBullets = [];
  for (const b of bullets) {
    if (b && !uniqBullets.includes(b)) uniqBullets.push(b);
  }
  const showBullets = uniqBullets.slice(0, 4);

  let headline;
  let summaryLine;

  if (winner === 'msl') {
    headline = 'MSL is better here';
    summaryLine = buildMslSummary({ extraCost, mslMax, slMax, marginSaved });
  } else if (winner === 'sl') {
    headline = 'SL is better here';
    const parts = [];
    if (extraCost != null && extraCost > 0) {
      parts.push(`MSL charges ${fmtMoney(extraCost)} more to enter`);
    }
    if (mslLosesMoreAtModerateDrop) {
      parts.push('loses more than the SL on moderate drops at expiry');
    }
    if (beWorse && beDiffPct != null) {
      parts.push(`with a breakeven about ${beDiffPct.toFixed(1)}% higher`);
    }
    if (slMax != null) {
      parts.push(`while the SL keeps full ${fmtMoney(slMax)} downside to $0`);
    }
    summaryLine = parts.length
      ? `${joinClauses(parts)}.`
      : 'Upfront cost and breakeven favor the simpler synthetic long.';
  } else {
    headline = 'Close call';
    summaryLine = mslLosesMoreAtModerateDrop
      ? 'MSL caps worst-case loss and saves margin, but costs much more upfront and loses more on moderate drops — pick based on how deep a dip you expect.'
      : 'Neither structure clearly wins on cost, capped loss, margin, and drawdown paths — compare the table below.';
    if (!showBullets.length) {
      showBullets.push('Scores are within the close-call band on the documented rules.');
    }
  }

  if (!assertVerdictGrammarOk(summaryLine)) {
    summaryLine = summaryLine.replace(/\bbut\s+and\b/gi, 'and');
  }

  const detailParagraph = formatSlVsMslDetailParagraph({
    winner,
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
  });

  return {
    winner,
    headline,
    summaryLine,
    bullets: showBullets,
    footer,
    detailParagraph,
    debug: { mslScore, slScore, extraCostRatio, lossRedPct, beDiffPct, mslLosesMoreAtModerateDrop },
  };
}

export function formatSlVsMslDetailParagraph(m) {
  const winner = m.winner;
  const parts = [];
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
  if (winner === 'msl') {
    parts.push(
      'Net: capped tail risk and margin can justify the extra debit if you expect a deep crash more than a moderate dip.',
    );
  } else if (winner === 'sl') {
    parts.push(
      'Net: simpler entry and better moderate-drop P/L favor the SL unless you need the MSL tail cap.',
    );
  } else {
    parts.push(
      'Net: trade-off between moderate-drop P&amp;L and tail-risk cap — align with your margin buffer and dip scenario.',
    );
  }
  return parts.join(' ');
}