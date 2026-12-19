/**
 * Plan a roll — copyable ticket text (plain + Thinkorswim-style reference line).
 * Copy-only; no order placement or broker links.
 */

const TOS_MONTHS = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function formatTicketStrike(k) {
  const n = num(k);
  if (n == null) return '—';
  return Math.abs(n - Math.round(n)) < 0.001 ? String(Math.round(n)) : n.toFixed(2);
}

/** @param {string} dateStr - ISO YYYY-MM-DD */
export function formatTosExpiry(dateStr) {
  const s = String(dateStr || '').trim();
  if (!s) return '';
  const d = new Date(s.includes('T') ? s : `${s}T12:00:00Z`);
  if (Number.isNaN(d.getTime())) return '';
  const day = d.getUTCDate();
  const mon = TOS_MONTHS[d.getUTCMonth()];
  const yy = String(d.getUTCFullYear()).slice(-2);
  return `${day} ${mon} ${yy}`;
}

/**
 * Positive = net debit per share; negative = net credit.
 * @param {object} spec
 */
export function rollTicketNetPerShare(spec) {
  if (spec.netAmountPerShare != null && Number.isFinite(Number(spec.netAmountPerShare))) {
    return Number(spec.netAmountPerShare);
  }
  const a = Math.abs(num(spec.amountPerShare) || 0);
  if (!a) return 0;
  return spec.isCredit ? -a : a;
}

function spreadKind(spec) {
  const expC = String(spec.expiryClose || spec.expiry || '').slice(0, 10);
  const expO = String(spec.expiryOpen || spec.expiry || '').slice(0, 10);
  if (!expC || !expO || expC === expO) return 'VERTICAL';
  const k1 = num(spec.closeStrike);
  const k2 = num(spec.openStrike);
  if (k1 != null && k2 != null && Math.abs(k1 - k2) < 0.001) return 'CALENDAR';
  return 'DIAGONAL';
}

/**
 * @param {object} spec
 * @param {string} spec.ticker
 * @param {'call'|'put'} spec.right
 * @param {number} spec.closeStrike
 * @param {number} spec.openStrike
 * @param {string} spec.expiryClose
 * @param {string} [spec.expiryOpen]
 * @param {number} [spec.quantity]
 * @param {number} [spec.amountPerShare]
 * @param {boolean} [spec.isCredit]
 * @param {string} [spec.label]
 */
export function formatRollTicketPlainText(spec) {
  const sym = String(spec.ticker || '').toUpperCase();
  const right = spec.right === 'put' ? 'PUT' : 'CALL';
  const label = spec.label || `${right} roll`;
  const expC = String(spec.expiryClose || spec.expiry || '').slice(0, 10);
  const expO = String(spec.expiryOpen || spec.expiryClose || spec.expiry || '').slice(0, 10);
  const qty = Math.max(1, Math.abs(num(spec.quantity) || 1));
  const net = rollTicketNetPerShare(spec);
  const perContract = Math.abs(net) * 100 * qty;

  const lines = [
    `${sym} — ${label}`,
    `SELL TO CLOSE ${expC} $${formatTicketStrike(spec.closeStrike)} ${right}`,
    `BUY TO OPEN ${expO} $${formatTicketStrike(spec.openStrike)} ${right}`,
  ];
  if (qty > 1) lines.push(`Quantity: ${qty} contract${qty === 1 ? '' : 's'}`);
  if (net < 0) {
    lines.push(`Net CREDIT $${Math.abs(net).toFixed(2)}/share ($${perContract.toFixed(0)} total)`);
  } else if (net > 0) {
    lines.push(`Net DEBIT $${net.toFixed(2)}/share ($${perContract.toFixed(0)} total)`);
  } else {
    lines.push('Net: even');
  }
  lines.push('Reference only — Not advice.');
  return lines.join('\n');
}

export function formatRollTicketTosLine(spec) {
  const sym = String(spec.ticker || '').toUpperCase();
  const right = spec.right === 'put' ? 'PUT' : 'CALL';
  const qty = Math.max(1, Math.abs(num(spec.quantity) || 1));
  const k1 = num(spec.closeStrike);
  const k2 = num(spec.openStrike);
  const low = k1 != null && k2 != null ? Math.min(k1, k2) : (k1 ?? k2);
  const high = k1 != null && k2 != null ? Math.max(k1, k2) : (k1 ?? k2);
  const expC = formatTosExpiry(spec.expiryClose || spec.expiry);
  const expO = formatTosExpiry(spec.expiryOpen || spec.expiryClose || spec.expiry);
  const net = rollTicketNetPerShare(spec);
  const isCredit = net < 0;
  const side = isCredit ? 'SELL' : 'BUY';
  const qtySign = isCredit ? '-' : '+';
  const price = Math.abs(net).toFixed(2);
  const kind = spreadKind(spec);

  if (kind === 'VERTICAL') {
    return `${side} ${qtySign}${qty} VERTICAL ${sym} 100 ${expC} ${formatTicketStrike(low)}/${formatTicketStrike(high)} ${right} @${price} LMT`;
  }
  if (kind === 'CALENDAR') {
    const strike = formatTicketStrike(k1 ?? k2);
    return `${side} ${qtySign}${qty} CALENDAR ${sym} 100 ${expC} ${expO} ${strike} ${right} @${price} LMT`;
  }
  return `${side} ${qtySign}${qty} DIAGONAL ${sym} 100 ${expC} ${expO} ${formatTicketStrike(low)}/${formatTicketStrike(high)} ${right} @${price} LMT`;
}

export function buildRollTicketSpec({
  ticker,
  right,
  closeStrike,
  openStrike,
  expiry,
  expiryOpen,
  amountPerShare,
  isCredit,
  quantity,
  label,
}) {
  const exp = String(expiry || '').slice(0, 10);
  return {
    ticker,
    right: right === 'put' ? 'put' : 'call',
    closeStrike,
    openStrike,
    expiryClose: exp,
    expiryOpen: String(expiryOpen || expiry || '').slice(0, 10),
    expiry: exp,
    amountPerShare,
    isCredit: !!isCredit,
    quantity: quantity != null ? quantity : 1,
    label,
  };
}