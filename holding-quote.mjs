/**
 * Underlying quote resolution for My Holdings (same sources as health / Manage).
 */

function num(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function isValidUnderlyingPrice(n) {
  const x = num(n);
  return x != null && x > 0;
}

export function normalizeUnderlyingPrice(n) {
  return isValidUnderlyingPrice(n) ? num(n) : null;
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
 * Resolve ticker for a group (manual overrides may omit group.symbol).
 * @param {object} [group]
 * @param {string} [fallback]
 */
export function holdingsGroupUnderlyingSymbol(group, fallback) {
  if (group && group.symbol) return String(group.symbol).toUpperCase();
  for (const leg of (group && group.legs) || []) {
    const p = leg.position || leg;
    if (p && p.symbol) return String(p.symbol).toUpperCase();
  }
  return String(fallback || '').toUpperCase();
}

/**
 * @param {string} symbol
 * @param {{ cardRow?: object, holdings?: object[], holdingsRefreshedAt?: number|null, underlyingBySymbol?: Record<string, number> }} opts
 */
export function resolveUnderlyingQuote(symbol, opts) {
  const sym = String(symbol || '').toUpperCase();
  const card = opts && opts.cardRow;
  let price = null;
  let changePct = null;
  let asOfMs = null;
  let source = null;

  if (card && isValidUnderlyingPrice(card.price) && !card.loading) {
    price = Number(card.price);
    if (card.changePct != null && isFinite(Number(card.changePct))) changePct = Number(card.changePct);
    if (card.priceAsOf != null && isFinite(Number(card.priceAsOf))) asOfMs = Number(card.priceAsOf);
    else if (card.updatedAt != null && isFinite(Number(card.updatedAt))) asOfMs = Number(card.updatedAt);
    source = 'dashboard';
  }

  const cache = opts && opts.underlyingBySymbol;
  if (price == null && cache && isValidUnderlyingPrice(cache[sym])) {
    price = Number(cache[sym]);
    source = 'holdings-cache';
  }

  if (price == null && opts && opts.holdings) {
    for (const h of opts.holdings) {
      if (String(h.symbol || '').toUpperCase() !== sym) continue;
      if (h.type === 'stock' && isValidUnderlyingPrice(h.price)) {
        price = Number(h.price);
        if (opts.holdingsRefreshedAt != null) asOfMs = Number(opts.holdingsRefreshedAt);
        source = 'broker';
        break;
      }
    }
  }

  price = normalizeUnderlyingPrice(price);

  return { symbol: sym, price, changePct, asOfMs, source };
}