// Shared MR 4H bar schedule — extended-hours bars anchored to America/New_York.
// Closes at 08:00, 12:00, 16:00, 20:00 ET (04–08, 08–12, 12–16, 16–20 bars).
// Used by worker.js and synced into marketwatch-dev.html.

export const MR_4H_CLOSES_ET = [8, 12, 16, 20];
export const MR_4H_BAR_MS = 4 * 3600000;
export const MR_STALE_MS = 5 * 24 * 60 * 60 * 1000;
export const MR_CLOSE_GRACE_MS = 15 * 60 * 1000;

const TZ_NY = 'America/New_York';
const TZ_CT = 'America/Chicago';

let NY_DTF = null;
function nyDtf() {
  if (!NY_DTF) {
    NY_DTF = new Intl.DateTimeFormat('en-US', {
      timeZone: TZ_NY,
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', weekday: 'short', hour12: false,
    });
  }
  return NY_DTF;
}

const NY_PARTS_CACHE = new Map();
export function nyDateParts(nowMs) {
  // Minute-level cache: one Intl formatter, reused (creating formatters is very slow in browsers).
  const minuteKey = Math.floor(Number(nowMs) / 60000);
  const hit = NY_PARTS_CACHE.get(minuteKey);
  if (hit) return hit;
  const parts = {};
  for (const p of nyDtf().formatToParts(new Date(nowMs))) {
    if (p.type !== 'literal') parts[p.type] = p.value;
  }
  const h = Number(parts.hour);
  const out = {
    y: Number(parts.year),
    m: Number(parts.month),
    d: Number(parts.day),
    h: h === 24 ? 0 : h,
    mi: Number(parts.minute),
    wd: parts.weekday,
  };
  if (NY_PARTS_CACHE.size > 5000) NY_PARTS_CACHE.clear();
  NY_PARTS_CACHE.set(minuteKey, out);
  return out;
}

/** NY wall-clock time to UTC ms using the zone offset (two passes handle DST edges). */
export function nyLocalToUtcMs(y, m, d, h, mi) {
  const wall = Date.UTC(y, m - 1, d, h, mi);
  let t = wall + 5 * 3600000;
  for (let i = 0; i < 3; i++) {
    const p = nyDateParts(t);
    const seen = Date.UTC(p.y, p.m - 1, p.d, p.h, p.mi);
    const diff = wall - seen;
    if (diff === 0) return t;
    t += diff;
  }
  return t;
}

function shiftNyCalendar(y, m, d, deltaDays) {
  const anchor = nyLocalToUtcMs(y, m, d, 12, 0);
  const p = nyDateParts(anchor + deltaDays * 86400000);
  return { y: p.y, m: p.m, d: p.d, wd: p.wd };
}

function prevNyWeekday(y, m, d) {
  let cur = shiftNyCalendar(y, m, d, -1);
  while (cur.wd === 'Sat' || cur.wd === 'Sun') cur = shiftNyCalendar(cur.y, cur.m, cur.d, -1);
  return cur;
}

function nextNyWeekday(y, m, d) {
  let cur = shiftNyCalendar(y, m, d, 1);
  while (cur.wd === 'Sat' || cur.wd === 'Sun') cur = shiftNyCalendar(cur.y, cur.m, cur.d, 1);
  return cur;
}

function nyCloseUtcMs(y, m, d, closeHour) {
  return nyLocalToUtcMs(y, m, d, closeHour, 0);
}

/** Ordered close timestamps (ms) for `dayCount` NY calendar days ending at anchor day. */
function nyCloseTimesBackFrom(y, m, d, dayCount) {
  const out = [];
  let cur = nyDateParts(nyLocalToUtcMs(y, m, d, 12, 0));
  for (let i = 0; i < dayCount; i++) {
    if (cur.wd !== 'Sat' && cur.wd !== 'Sun') {
      for (const h of MR_4H_CLOSES_ET) out.push(nyCloseUtcMs(cur.y, cur.m, cur.d, h));
    }
    cur = shiftNyCalendar(cur.y, cur.m, cur.d, -1);
  }
  return out.sort((a, b) => a - b);
}

/**
 * Most recent 4H close (ms) that counts for staleness: the latest scheduled close C
 * where now >= C + MR_CLOSE_GRACE_MS. Weekends use Friday 20:00 ET until Monday 08:00 ET.
 */
export function latestClosed4hBarCloseMs(nowMs) {
  const now = nowMs == null ? Date.now() : nowMs;
  const staleAfter = now - MR_CLOSE_GRACE_MS;
  const p = nyDateParts(now);
  const candidates = nyCloseTimesBackFrom(p.y, p.m, p.d, 5);
  let best = null;
  for (const c of candidates) {
    if (c <= staleAfter) best = c;
  }
  if (best != null) return best;
  const fri = prevNyWeekday(p.y, p.m, p.d);
  return nyCloseUtcMs(fri.y, fri.m, fri.d, MR_4H_CLOSES_ET[MR_4H_CLOSES_ET.length - 1]);
}

/** Bar-open ms of the most recent fully closed 4H bar (ET anchor). */
export function latestClosedUs4hBarOpenMs(nowMs) {
  return latestClosed4hBarCloseMs(nowMs) - MR_4H_BAR_MS;
}

export function latestClosedUs4hBarCloseMs(nowMs) {
  return latestClosed4hBarCloseMs(nowMs);
}

export function nextUs4hBarCloseMs(nowMs) {
  const now = nowMs == null ? Date.now() : nowMs;
  const p = nyDateParts(now);
  const forward = [];
  let cur = { y: p.y, m: p.m, d: p.d, wd: p.wd };
  for (let day = 0; day < 8; day++) {
    if (cur.wd !== 'Sat' && cur.wd !== 'Sun') {
      for (const h of MR_4H_CLOSES_ET) {
        const c = nyCloseUtcMs(cur.y, cur.m, cur.d, h);
        if (c > now) forward.push(c);
      }
    }
    const nxt = shiftNyCalendar(cur.y, cur.m, cur.d, 1);
    cur = { y: nxt.y, m: nxt.m, d: nxt.d, wd: nxt.wd };
    if (cur.wd === 'Sat' || cur.wd === 'Sun') {
      const mon = nextNyWeekday(nxt.y, nxt.m, nxt.d);
      cur = { y: mon.y, m: mon.m, d: mon.d, wd: mon.wd };
    }
  }
  forward.sort((a, b) => a - b);
  if (forward.length) return forward[0];
  const mon = nextNyWeekday(p.y, p.m, p.d);
  return nyCloseUtcMs(mon.y, mon.m, mon.d, MR_4H_CLOSES_ET[0]);
}

export function formatMrPendingCt(nowMs) {
  const closeMs = nextUs4hBarCloseMs(nowMs);
  const label = new Intl.DateTimeFormat('en-US', {
    timeZone: TZ_CT,
    hour: 'numeric',
    minute: '2-digit',
    timeZoneName: 'short',
  }).format(new Date(closeMs));
  return 'MR pending — next update ~' + label;
}

/** True if ms is within one minute of an ET 4H bar open (04/08/12/16) or close (08/12/16/20). */
export function alignsToEt4hBoundary(ms) {
  const p = nyDateParts(ms);
  if (p.mi !== 0) return null;
  const opens = [4, 8, 12, 16];
  const closes = MR_4H_CLOSES_ET;
  if (opens.includes(p.h)) return 'open';
  if (closes.includes(p.h)) return 'close';
  return null;
}

/** Candle close time (ms) inferred from bar_key / barKey (TradingView bar open or close). */
export function mrBarCloseMsFromKey(barKey, intervalMs = MR_4H_BAR_MS) {
  if (barKey == null || !Number.isFinite(Number(barKey))) return null;
  const key = Number(barKey);
  const kind = alignsToEt4hBoundary(key);
  if (kind === 'close') return key;
  if (kind === 'open') return key + intervalMs;
  return key + intervalMs;
}

export function formatMrCandleCloseCt(mrRec, nowMs) {
  if (!mrRec) return '';
  const barKey = mrRec.barKey != null ? mrRec.barKey : mrRec.bar_key;
  let closeMs = null;
  if (barKey != null && Number.isFinite(Number(barKey))) {
    closeMs = mrBarCloseMsFromKey(barKey);
  }
  if (closeMs == null && mrRec.updatedAt != null && Number.isFinite(Number(mrRec.updatedAt))) {
    closeMs = Number(mrRec.updatedAt);
  }
  if (closeMs == null || !Number.isFinite(closeMs)) return '';
  return new Intl.DateTimeFormat('en-US', {
    timeZone: TZ_CT,
    month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short',
  }).format(new Date(closeMs));
}

export function isMrStale(mrRecord, nowMs) {
  if (!mrRecord) return false;
  const raw = mrRecord.value != null ? mrRecord.value : mrRecord.mr;
  const n = raw == null || raw === '' ? null : Number(raw);
  if (n == null || !Number.isFinite(n)) return false;
  const now = nowMs == null ? Date.now() : nowMs;
  const updatedAt = mrRecord.updatedAt != null ? Number(mrRecord.updatedAt) : null;
  if (updatedAt != null && Number.isFinite(updatedAt) && now - updatedAt > MR_STALE_MS) return true;

  const barKey = mrRecord.barKey != null ? mrRecord.barKey : mrRecord.bar_key;
  const latestOpen = latestClosedUs4hBarOpenMs(now);
  const latestClose = latestClosed4hBarCloseMs(now);

  if (barKey != null && Number.isFinite(Number(barKey))) {
    const key = Number(barKey);
    const barClose = mrBarCloseMsFromKey(key);
    if (barClose != null && barClose >= latestClose) return false;
    return key < latestOpen;
  }
  if (updatedAt != null && Number.isFinite(updatedAt)) return updatedAt < latestClose;
  return false;
}