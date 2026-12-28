/**
 * Collar tab MR timing row + summary (hedge and tax/lock). SYNC: marketwatch-dev.html
 */

export const COLLAR_MR_MIN = 2;

export function collarMrTriggerLabel(mode) {
  void mode;
  return '+2 or higher';
}

export function collarMrWaitSummaryText(mode) {
  void mode;
  return 'Good structure — wait for MR +2';
}

/** Same rounding as analyzer header MR (mrParts). */
export function formatCollarMrDisplay(mr) {
  if (mr == null || !Number.isFinite(Number(mr))) return null;
  const n = Number(mr);
  return (n > 0 ? '+' : '') + n.toFixed(2);
}

/**
 * @returns {{ autoMet: boolean, allowManual: boolean, badgePass: boolean, tone: string }}
 */
export function evaluateCollarMrTiming({ mr, mrStale, manualConfirmed, threshold = COLLAR_MR_MIN }) {
  const hasMr = mr != null && Number.isFinite(Number(mr));
  const manual = !!manualConfirmed;
  if (!hasMr) {
    return {
      autoMet: false,
      allowManual: true,
      badgePass: manual,
      tone: manual ? 'pass' : 'wait',
    };
  }
  if (mrStale) {
    return {
      autoMet: false,
      allowManual: true,
      badgePass: manual,
      tone: manual ? 'pass' : 'stale',
    };
  }
  const met = Number(mr) >= threshold;
  return {
    autoMet: met,
    allowManual: false,
    badgePass: met,
    tone: met ? 'pass' : 'not_met',
  };
}

export function collarMrTimingLineText({ ticker, mr, mrStale, ageStr, mode }) {
  const tk = String(ticker || '').toUpperCase();
  const trigger = collarMrTriggerLabel(mode);
  const shown = formatCollarMrDisplay(mr);
  if (shown == null) {
    return `${tk} — no MR reading yet — needs ${trigger} (4h, extended hours)`;
  }
  let text = `${tk} MR ${shown} — needs ${trigger} (4h, extended hours)`;
  if (ageStr) text += ` · ${ageStr}`;
  if (mrStale) text += ' · stale — check chart';
  return text;
}

export function collarScoreSummary({ score, total, structureTimingMet }) {
  const pct = total ? score / total : 0;
  const strongStructure = pct >= 0.70;
  if (strongStructure && structureTimingMet) {
    return { cls: 'strong', word: '✅ Strong setup', label: `✅ Strong setup` };
  }
  if (strongStructure && !structureTimingMet) {
    return { cls: 'moderate', word: `⚠️ ${collarMrWaitSummaryText('hedge')}`, label: `⚠️ ${collarMrWaitSummaryText('hedge')}` };
  }
  if (pct >= 0.40) return { cls: 'moderate', word: '⚠️ Moderate setup', label: '⚠️ Moderate setup' };
  return { cls: 'weak', word: '❌ Weak setup', label: '❌ Weak setup' };
}

export function collarStructureTimingMet(timingState) {
  return !!(timingState && timingState.badgePass);
}