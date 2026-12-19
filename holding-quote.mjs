/**
 * Underlying quote resolution for My Holdings (same sources as health / Manage).
 */

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function formatHealthPrice(n) {
  const x = num(n);
  if (x == null) return null;
  return `$${Number.isInteger(x) ? x : x.toFixed(2)}`;
}

export function formatHealthStrike(k) {
  const x = num(k);
  if (x == null) return 'your strike';
  return `$${Number.isInteger(x) ? x : x.toFixed(2)}`;
}

/**
 * @param {string} symbol
 * @param {{ cardRow?: object, holdings?: object[], holdingsRefreshedAt?: number|null }} opts
 */
export function resolveUnderlyingQuote(symbol, opts) {
  const sym = String(symbol || '').toUpperCase();
  const card = opts && opts.cardRow;
  let price = null;
  let changePct = null;
  let asOfMs = null;
  let source = null;

  if (card && card.price != null && isFinite(Number(card.price)) && !card.loading) {
    price = Number(card.price);
    if (card.changePct != null && isFinite(Number(card.changePct))) changePct = Number(card.changePct);
    if (card.priceAsOf != null && isFinite(Number(card.priceAsOf))) asOfMs = Number(card.priceAsOf);
    else if (card.updatedAt != null && isFinite(Number(card.updatedAt))) asOfMs = Number(card.updatedAt);
    source = 'dashboard';
  }

  if (price == null && opts && opts.holdings) {
    for (const h of opts.holdings) {
      if (String(h.symbol || '').toUpperCase() !== sym) continue;
      if (h.type === 'stock' && num(h.price) != null) {
        price = num(h.price);
        if (opts.holdingsRefreshedAt != null) asOfMs = Number(opts.holdingsRefreshedAt);
        source = 'broker';
        break;
      }
    }
  }

  return { symbol: sym, price, changePct, asOfMs, source };
}