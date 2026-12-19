/**
 * Plain-English verdict for Plan a roll scan results (SL / MSL).
 */

import { isRollPricingPass } from './msl-roll-pricing.mjs';

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function fmtStrike(k) {
  if (k == null || !Number.isFinite(Number(k))) return '—';
  const n = Number(k);
  const s = Math.abs(n - Math.round(n)) < 0.001 ? String(Math.round(n)) : n.toFixed(2);
  return '$' + s;
}

function fmtMr(mr) {
  if (mr == null || !Number.isFinite(Number(mr))) return '—';
  const n = Number(mr);
  const sign = n > 0 ? '+' : '';
  return sign + n.toFixed(1);
}

function fmtCashPerShare(amount, isCredit) {
  const a = Math.abs(num(amount) || 0);
  const label = isCredit ? 'credit' : 'debit';
  return `about $${a.toFixed(2)} ${label}`;
}

/**
 * One leg roll line for the green verdict card.
 */
export function formatRollLegPlain({ leg, fromStrike, toStrike, amount, isCredit }) {
  const sell = fmtStrike(fromStrike);
  const buy = fmtStrike(toStrike);
  const cash = fmtCashPerShare(amount, isCredit);
  if (leg === 'put') {
    return `Sell ${sell} put, buy ${buy} put for ${cash}`;
  }
  return `Sell ${sell} call, buy ${buy} call for ${cash}`;
}

/**
 * @returns {{ bottomMr: boolean, buyDiv: boolean, confluence: boolean }}
 */
export function planRollChecklistState({
  mrDeep,
  buyDivConfirmed,
  confluence,
  rollDownTiming,
  putRollUpTiming,
}) {
  return {
    bottomMr: !!mrDeep,
    buyDiv: !!buyDivConfirmed,
    confluence: !!confluence,
    rollDownTiming: rollDownTiming != null ? !!rollDownTiming : (!!mrDeep || !!buyDivConfirmed),
    putRollUpTiming: !!putRollUpTiming,
  };
}

function candidatePassesLauraPricing(best) {
  if (!best || best.viable === false) return false;
  if (best.pricingTier != null) return isRollPricingPass(best.pricingTier);
  return true;
}

/**
 * @typedef {'wait'|'window_no_price'|'roll_now'} RollVerdictKind
 */

/**
 * @param {object} input
 * @returns {{
 *   kind: RollVerdictKind,
 *   headline: string,
 *   reason: string,
 *   rollLines: string[],
 * }}
 */
export function computeMslRollVerdict(input) {
  const ticker = String(input.ticker || '').toUpperCase();
  const isSlRoll = !!input.isSlRoll;
  const hasMR = !!input.hasMR;
  const mr = num(input.mr);
  const buyDivConfirmed = !!input.buyDivConfirmed;
  const confluence = !!input.confluence;
  const callStrike = num(input.callStrike);
  const putStrike = num(input.putStrike);
  const bestCall = input.bestCall || null;
  const bestPut = input.bestPut || null;

  const mrDeep = hasMR && mr != null && mr <= -2;
  const rollOpen = mrDeep || buyDivConfirmed;

  if (!rollOpen) {
    let reason;
    if (!hasMR) {
      reason = ticker
        ? `No MR reading for ${ticker} — set up its TradingView alert to know when to roll.`
        : 'No MR reading — set up TradingView alerts to know when to roll.';
    } else {
      reason = `Laura rolls only near a bottom (MR at or below −2, or a buy divergence). MR is ${fmtMr(mr)} now.`;
    }
    return {
      kind: 'wait',
      headline: 'Wait — no roll window yet',
      reason,
      rollLines: [],
    };
  }

  const callOk = candidatePassesLauraPricing(bestCall) && callStrike != null;
  const putOk = candidatePassesLauraPricing(bestPut) && putStrike != null && !isSlRoll;
  const hasPricedRoll = isSlRoll ? callOk : (callOk || putOk);

  if (!hasPricedRoll) {
    return {
      kind: 'window_no_price',
      headline: 'Roll window open — but no strike is cheap enough yet',
      reason: 'Check again later when the chain offers a roll that passes Laura\'s pricing rules.',
      rollLines: [],
    };
  }

  const rollLines = [];
  if (callOk) {
    rollLines.push(formatRollLegPlain({
      leg: 'call',
      fromStrike: callStrike,
      toStrike: bestCall.strike,
      amount: bestCall.amount,
      isCredit: !!bestCall.isCredit,
    }));
  }
  if (putOk) {
    rollLines.push(formatRollLegPlain({
      leg: 'put',
      fromStrike: putStrike,
      toStrike: bestPut.strike,
      amount: bestPut.amount,
      isCredit: true,
    }));
  }

  const headline = rollLines.length === 1
    ? `Roll now: ${rollLines[0]}`
    : `Roll now: ${rollLines.join('. ')}`;

  return {
    kind: 'roll_now',
    headline,
    reason: 'Prices use conservative natural quotes; confirm in your broker before placing orders.',
    rollLines,
  };
}