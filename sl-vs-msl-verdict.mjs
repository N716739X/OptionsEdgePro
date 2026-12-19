/**
 * Plain-language verdict for the SL vs MSL initial-trade comparison tab.
 *
 * Scoring rules (documented constants below):
 * 1. **Max-loss trade-off** — When the MSL caps worst-case loss below the SL, compute
 *    `extraCostRatio = (MSL net debit − SL net debit) / (SL max loss − MSL max loss)`.
 *    Favor **MSL** when extraCostRatio ≤ EXTRA_COST_RATIO_MSL (pay at most ~40% of savings upfront).
 *    Favor **SL** when extraCostRatio > EXTRA_COST_RATIO_SL and breakeven is materially worse.
 * 2. **Breakeven** — Favor **SL** when the MSL breakeven is more than BE_WORSE_PCT % above the SL.
 * 3. **Margin** — Favor **MSL** when SL margin is “large” (≥ SL_MARGIN_HIGH per contract or ≥
 *    MARGIN_RATIO × MSL spread margin) and max-loss reduction is meaningful (≥ MIN_LOSS_RED_PCT).
 * 4. **Close call** — When mslScore and slScore are within CLOSE_SCORE_GAP, no clear winner.
 */

export const EXTRA_COST_RATIO_MSL = 0.4;
export const EXTRA_COST_RATIO_SL = 0.55;
export const BE_WORSE_PCT = 5;
export const SL_MARGIN_HIGH = 8000;
export const MARGIN_RATIO = 1.35;
export const MIN_LOSS_RED_PCT = 15;
export const CLOSE_SCORE_GAP = 1;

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

/**
 * @param {{
 *   slNetDebit100?: number|null,
 *   mslNetDebit100?: number|null,
 *   slMaxLoss100?: number|null,
 *   mslMaxLoss100?: number|null,
 *   slBreakeven?: number|null,
 *   mslBreakeven?: number|null,
 *   slMargin100?: number|null,
 *   mslMargin100?: number|null,
 * }} input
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

  const footer = 'Educational tool — Not advice.';
  const bullets = [];

  if (slCost == null && mslCost == null) {
    return {
      winner: 'incomplete',
      headline: 'Need net debit for both structures',
      summaryLine: 'Add leg prices or pick another expiry to compare upfront cost.',
      bullets: [],
      footer,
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

  let mslScore = 0;
  let slScore = 0;

  if (extraCostRatio != null && lossSaved > 0) {
    if (extraCostRatio <= EXTRA_COST_RATIO_MSL) {
      mslScore += 3;
      bullets.push(
        `MSL costs ${fmtMoney(extraCost)} more upfront but saves ${fmtMoney(lossSaved)} at max loss (${extraCostRatio <= 0.2 ? 'efficient' : 'within'} the ~40% premium-for-protection rule).`,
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
  } else if (
    marginSaved != null &&
    marginSaved > 500 &&
    mslMargin != null
  ) {
    mslScore += 1;
  }

  if (slMax == null || mslMax == null) {
    bullets.push('Max loss not available for one side — treat risk numbers as estimates.');
  }

  let winner = 'close';
  if (Math.abs(mslScore - slScore) > CLOSE_SCORE_GAP) {
    winner = mslScore > slScore ? 'msl' : 'sl';
  }

  const uniqBullets = [];
  for (const b of bullets) {
    if (b && !uniqBullets.includes(b)) uniqBullets.push(b);
  }
  const showBullets = uniqBullets.slice(0, 3);

  let headline;
  let summaryLine;

  if (winner === 'msl') {
    headline = 'MSL is better here';
    const parts = [];
    if (extraCost != null && extraCost > 0) {
      parts.push(`costs ${fmtMoney(extraCost)} more upfront`);
    } else if (extraCost != null && extraCost <= 0) {
      parts.push(`costs ${fmtMoney(Math.abs(extraCost))} less upfront`);
    }
    if (mslMax != null && slMax != null) {
      parts.push(
        `caps your worst-case loss at ${fmtMoney(mslMax)} vs ${fmtMoney(slMax)} for the SL`,
      );
    }
    if (marginSaved != null && marginSaved > 0) {
      parts.push('and uses less margin');
    }
    summaryLine = parts.length ? parts.join(' but ') + '.' : 'Risk/cost trade-off favors the capped MSL structure.';
  } else if (winner === 'sl') {
    headline = 'SL is better here';
    const parts = [];
    if (extraCost != null && extraCost > 0) {
      parts.push(`MSL charges ${fmtMoney(extraCost)} more to enter`);
    }
    if (beWorse && beDiffPct != null) {
      parts.push(`with a breakeven about ${beDiffPct.toFixed(1)}% higher`);
    }
    if (slMax != null) {
      parts.push(`the SL keeps a lower breakeven but full ${fmtMoney(slMax)} downside to $0`);
    }
    summaryLine = parts.length ? parts.join(', and ') + '.' : 'Upfront cost and breakeven favor the simpler synthetic long.';
  } else {
    headline = 'Close call';
    summaryLine =
      'Neither structure clearly wins on cost, capped loss, and margin — compare the table below and your margin buffer.';
    if (!showBullets.length) {
      showBullets.push('Scores are within the close-call band on the documented rules.');
    }
  }

  return {
    winner,
    headline,
    summaryLine,
    bullets: showBullets,
    footer,
    debug: { mslScore, slScore, extraCostRatio, lossRedPct, beDiffPct },
  };
}