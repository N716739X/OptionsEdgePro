/**
 * MarketData options expirations use Thursday settlement dates for monthlies.
 * Chain requests must use the API date; broker Friday labels are display-only.
 */

/** Broker-facing expiration label (Thu API dates → display Friday). */
export function expiryDisplayBroker(isoDate) {
  if (!isoDate) return isoDate;
  const dt = new Date(`${isoDate}T12:00:00`);
  if (dt.getDay() === 4) {
    dt.setDate(dt.getDate() + 1);
    const y = dt.getFullYear();
    const m = String(dt.getMonth() + 1).padStart(2, '0');
    const d = String(dt.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
  }
  return isoDate;
}

/** Map a picked/display expiry back to the raw API date from an expirations list. */
export function matchApiExpiry(list, selected) {
  if (!selected) return null;
  const raw = Array.isArray(list) ? list : [];
  if (raw.includes(selected)) return selected;
  const dispSel = expiryDisplayBroker(selected);
  for (const e of raw) {
    if (expiryDisplayBroker(e) === selected || expiryDisplayBroker(e) === dispSel) return e;
  }
  return null;
}

/** Expiration query param for options chain URLs (never the Friday-shifted label). */
export function chainExpirationParam(displayOrApi, rawExpirations) {
  return matchApiExpiry(rawExpirations, displayOrApi) || displayOrApi;
}