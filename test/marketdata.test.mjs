import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildUpstreamUrl,
  earliestOnOrAfter,
  estimateNextEarnings,
  findBestExpiry,
  indicatorsFromCandles,
  isSharedCacheable,
  loadCandleIndicators,
  loadQuote,
  mapMarketDataQuote,
  reportDatesToYmd,
  resolveChainFetch,
  resolveEarningsDate,
  upstreamCacheKey,
  wilderAtrSeries,
} from '../worker.js';

const ENV = { MD_TOKEN: 'MD_SUPER_SECRET', TD_KEY: 'TD_SUPER_SECRET' };

test('MarketData quote maps 52-week levels and scales changepct to a percent', () => {
  const quote = mapMarketDataQuote({
    s: 'ok',
    last: [189.3],
    mid: [189.25],
    bid: [189.2],
    ask: [189.4],
    change: [2.32],
    changepct: [0.0124],
    '52weekHigh': [199.62],
    '52weekLow': [164.08],
    volume: [51234567],
  });
  assert.equal(quote.price, 189.3);
  assert.equal(quote.close, 189.3);
  assert.equal(quote.change, 2.32);
  assert.equal(quote.percent_change, 1.24);
  assert.equal(quote.changePct, 1.24);
  assert.equal(quote.fifty_two_week.high, 199.62);
  assert.equal(quote.fifty_two_week.low, 164.08);
  assert.equal(quote.week52H, 199.62);
  assert.equal(quote.week52L, 164.08);
  assert.equal(quote.volume, 51234567);
  assert.equal(mapMarketDataQuote({ s: 'error' }), null);
});

test('loadQuote uses MarketData first and TwelveData only after MarketData fails', async () => {
  const calls = [];
  const md = await loadQuote('aapl', ENV, {
    async getJson(url) {
      calls.push(url);
      return {
        s: 'ok', last: [10], change: [1], changepct: [0.05],
        '52weekHigh': [12], '52weekLow': [8],
      };
    },
  });
  assert.equal(md.source, 'marketdata');
  assert.equal(md.percent_change, 5);
  assert.equal(calls.length, 1);
  assert.match(calls[0], /stocks\/quotes\/AAPL/);
  assert.doesNotMatch(calls[0], /twelvedata/);

  const tdCalls = [];
  const td = await loadQuote('aapl', ENV, {
    async getJson(url) {
      tdCalls.push(url);
      if (url.includes('marketdata.app')) throw new Error('HTTP 402');
      return { close: '42.5', change: '1.5', percent_change: '3.6', fifty_two_week: { high: '50', low: '30' } };
    },
  });
  assert.equal(td.source, 'twelvedata');
  assert.equal(td.price, 42.5);
  assert.equal(td.percent_change, 3.6);
  assert.equal(td.week52H, 50);
  assert.ok(tdCalls.some(u => u.includes('twelvedata.com/quote')));

  await assert.rejects(
    loadQuote('aapl', { MD_TOKEN: 'x' }, { async getJson() { throw new Error('HTTP 500'); } }),
    /Quote unavailable/
  );
});

test('daily candles produce SMA-200 of the most recent closes and a 14-day Wilder ATR tail', () => {
  // Period-3 Wilder ATR, computed by hand:
  // TR = 2, 3, 2, 3, 2, 3
  // ATR0 = (2+3+2)/3 = 7/3
  // ATR1 = (14/3 + 3)/3 = 23/9
  // ATR2 = (46/9 + 2)/3 = 64/27
  // ATR3 = (128/27 + 3)/3 = 209/81
  const highs = [10, 12, 11, 13, 12, 14];
  const lows = [8, 9, 9, 10, 10, 11];
  const closes = [9, 11, 10, 12, 11, 13];
  const atr = wilderAtrSeries(highs, lows, closes, 3);
  assert.equal(atr.length, 4);
  assert.ok(Math.abs(atr[0] - 7 / 3) < 1e-9);
  assert.ok(Math.abs(atr[1] - 23 / 9) < 1e-9);
  assert.ok(Math.abs(atr[2] - 64 / 27) < 1e-9);
  assert.ok(Math.abs(atr[3] - 209 / 81) < 1e-9);

  const flat = Array(199).fill(10);
  const newestFirst = {
    s: 'ok',
    t: Array.from({ length: 201 }, (_, i) => 201 - i),
    h: [20, ...Array(200).fill(11)],
    l: [18, ...Array(200).fill(9)],
    c: [999, ...flat, 10],
  };
  assert.equal(newestFirst.c.length, 201);
  const ind = indicatorsFromCandles(newestFirst);
  // Sorted oldest → newest, the 999 is the latest close and stays inside the last 200.
  const expectedSma = (199 * 10 + 999) / 200;
  assert.ok(Math.abs(ind.sma200 - expectedSma) < 1e-9);
  assert.ok(ind.atrSeries.length > 0);
  assert.ok(ind.atrSeries.length <= 30);

  const short = indicatorsFromCandles({ s: 'ok', c: Array(199).fill(10), h: Array(199).fill(11), l: Array(199).fill(9) });
  assert.ok(Number.isNaN(short.sma200));
  assert.equal(indicatorsFromCandles({ s: 'error', c: [1] }), null);

  const long = {
    s: 'ok',
    c: Array(260).fill(4),
    h: Array(260).fill(5),
    l: Array(260).fill(3),
  };
  const full = indicatorsFromCandles(long);
  assert.equal(full.sma200, 4);
  assert.equal(full.atrSeries.length, 30);
  // Flat bars: true range is 2, so Wilder ATR stays 2. Oldest-first tail.
  assert.ok(full.atrSeries.every(v => Math.abs(v - 2) < 1e-9));
});

test('candle loader falls back to TwelveData SMA and ATR only when MarketData fails', async () => {
  const mdCalls = [];
  const md = await loadCandleIndicators('amd', ENV, {
    async getJson(url) {
      mdCalls.push(url);
      return { s: 'ok', c: Array(200).fill(7), h: Array(200).fill(8), l: Array(200).fill(6) };
    },
  });
  assert.equal(md.source, 'marketdata');
  assert.equal(md.sma200, 7);
  assert.equal(mdCalls.length, 1);
  assert.match(mdCalls[0], /stocks\/candles\/D\/AMD\/\?countback=260/);

  const tdCalls = [];
  const td = await loadCandleIndicators('amd', ENV, {
    async getJson(url) {
      tdCalls.push(url);
      if (url.includes('marketdata.app')) throw new Error('HTTP 404');
      if (url.includes('/sma')) return { values: [{ sma: '123.5' }] };
      if (url.includes('/atr')) return { values: [{ atr: '3' }, { atr: '2' }, { atr: '1' }] };
      throw new Error('unexpected ' + url);
    },
  });
  assert.equal(td.source, 'twelvedata');
  assert.equal(td.sma200, 123.5);
  assert.deepEqual(td.atrSeries, [1, 2, 3]);
  assert.equal(tdCalls.filter(u => u.includes('twelvedata')).length, 2);

  const none = await loadCandleIndicators('amd', { MD_TOKEN: 'x' }, {
    async getJson() { throw new Error('HTTP 500'); },
  });
  assert.equal(none.source, 'none');
  assert.deepEqual(none.atrSeries, []);
});

test('earnings reportDate timestamps become YYYY-MM-DD and fall back to TwelveData then the hardcoded table', async () => {
  const may15 = Date.UTC(2026, 4, 15) / 1000;
  assert.deepEqual(reportDatesToYmd([may15, 'nope']), ['2026-05-15']);
  assert.equal(earliestOnOrAfter(['2026-04-01', '2026-05-15', '2026-03-01'], '2026-04-01'), '2026-04-01');
  assert.equal(estimateNextEarnings(['2026-01-01'], new Date(Date.UTC(2026, 0, 15))), '2026-04-02');

  const now = new Date(Date.UTC(2026, 3, 1));
  const mdCalls = [];
  const hit = await resolveEarningsDate('amd', ENV, {
    now,
    async getJson(url) {
      mdCalls.push(url);
      return { s: 'ok', reportDate: [may15] };
    },
  });
  assert.equal(hit.source, 'marketdata');
  assert.equal(hit.date, '2026-05-15');
  assert.equal(hit.estimated, false);
  assert.equal(mdCalls.length, 1);
  assert.match(mdCalls[0], /from=2026-04-01/);
  assert.match(mdCalls[0], /to=2026-07-30/);

  const histCalls = [];
  const jan1 = Date.UTC(2026, 0, 1) / 1000;
  const estimated = await resolveEarningsDate('amd', ENV, {
    now: new Date(Date.UTC(2026, 1, 1)),
    async getJson(url) {
      histCalls.push(url);
      if (url.includes('from=')) return { s: 'ok', reportDate: [] };
      if (url.includes('countback=8')) return { s: 'ok', reportDate: [jan1] };
      throw new Error('TwelveData should not be called');
    },
  });
  assert.equal(estimated.source, 'marketdata');
  assert.equal(estimated.estimated, true);
  assert.equal(estimated.date, '2026-04-02');
  assert.equal(histCalls.length, 2);

  const tdCalls = [];
  const td = await resolveEarningsDate('nvda', ENV, {
    now,
    async getJson(url) {
      tdCalls.push(url);
      if (url.includes('marketdata.app')) {
        const err = new Error('HTTP 403');
        err.status = 403;
        throw err;
      }
      if (url.includes('earnings_calendar')) return { earnings: [{ date: '2026-06-01' }] };
      throw new Error('history should not be required');
    },
  });
  assert.equal(td.source, 'twelvedata');
  assert.equal(td.date, '2026-06-01');
  assert.equal(tdCalls.filter(u => u.includes('countback=8')).length, 0);
  assert.ok(tdCalls.some(u => u.includes('earnings_calendar')));

  const hardCalls = [];
  const hard = await resolveEarningsDate('amd', { MD_TOKEN: 'x' }, {
    now,
    async getJson(url) {
      hardCalls.push(url);
      throw new Error('HTTP 404');
    },
  });
  assert.equal(hard.source, 'hardcoded');
  assert.equal(hard.date, '2026-04-29');
  assert.equal(hardCalls.some(u => u.includes('twelvedata')), false);

  const none = await resolveEarningsDate('zzzz', { MD_TOKEN: 'x', TD_KEY: 'y' }, {
    now: new Date(Date.UTC(2026, 11, 17)),
    async getJson() { return { s: 'ok', reportDate: [], earnings: [] }; },
  });
  assert.equal(none.source, 'none');
  assert.equal(none.date, null);
});

function chainGet(script) {
  const calls = [];
  return {
    calls,
    async get(url) {
      calls.push(url);
      const step = script[calls.length - 1];
      return { status: step.status, text: step.text == null ? '' : step.text };
    },
  };
}

test('options chain tries mode=cached, accepts 203, and retries live on 204 or 402', async () => {
  const base = 'https://api.marketdata.app/v1/options/chain/AMD/?expiration=2027-01-15&side=put&token=SECRET';

  const hit = chainGet([{ status: 203, text: '{"s":"ok","strike":[100]}' }]);
  const cached = await resolveChainFetch(base, hit.get);
  assert.equal(cached.chainMode, 'cached');
  assert.equal(cached.status, 203);
  assert.equal(hit.calls.length, 1);
  assert.match(hit.calls[0], /mode=cached/);
  assert.match(hit.calls[0], /token=SECRET/);

  const miss = chainGet([
    { status: 204, text: '' },
    { status: 200, text: '{"s":"ok"}' },
  ]);
  const live = await resolveChainFetch(base, miss.get);
  assert.equal(live.chainMode, 'live');
  assert.equal(live.status, 200);
  assert.equal(miss.calls.length, 2);
  assert.match(miss.calls[0], /mode=cached/);
  assert.equal(new URL(miss.calls[1]).searchParams.has('mode'), false);
  assert.match(miss.calls[1], /expiration=2027-01-15/);

  const forbidden = chainGet([
    { status: 402, text: '{"s":"error"}' },
    { status: 200, text: '{"s":"ok"}' },
  ]);
  const retried = await resolveChainFetch(base, forbidden.get);
  assert.equal(retried.chainMode, 'live');
  assert.equal(forbidden.calls.length, 2);

  const quote = chainGet([{ status: 200, text: '{}' }]);
  const notChain = await resolveChainFetch('https://api.marketdata.app/v1/stocks/quotes/AMD/?token=SECRET', quote.get);
  assert.equal(notChain.chainMode, null);
  assert.equal(new URL(quote.calls[0]).searchParams.has('mode'), false);
});

test('shared cache keys drop vendor secrets and skip private app routes', () => {
  const key = upstreamCacheKey('https://api.marketdata.app/v1/stocks/quotes/AMD/?52week=true&token=SECRET&apikey=ALSO');
  assert.equal(new URL(key).searchParams.has('token'), false);
  assert.equal(new URL(key).searchParams.has('apikey'), false);
  assert.equal(new URL(key).searchParams.get('52week'), 'true');
  assert.equal(isSharedCacheable(key), true);
  assert.equal(isSharedCacheable('https://api.twelvedata.com/quote?symbol=AMD&apikey=SECRET'), true);
  assert.equal(isSharedCacheable('https://worker.test/api/mr'), false);
  assert.equal(isSharedCacheable('https://worker.test/api/auth/login'), false);
  assert.equal(isSharedCacheable('https://worker.test/api/stripe/webhook'), false);
  assert.equal(isSharedCacheable('https://worker.test/stripe/checkout'), false);
});

test('proxy allowlist admits quotes, candles, and earnings and drops unknown params', () => {
  const env = ENV;
  const quote = buildUpstreamUrl({
    mdPath: 'stocks/quotes/aapl',
    searchParams: new URLSearchParams({ '52week': 'true', extended: 'true', token: 'client', debug: '1' }),
    env,
  });
  const quoteUrl = new URL(quote.url);
  assert.equal(quoteUrl.pathname, '/v1/stocks/quotes/AAPL/');
  assert.equal(quoteUrl.searchParams.get('token'), 'MD_SUPER_SECRET');
  assert.equal(quoteUrl.searchParams.get('52week'), 'true');
  assert.equal(quoteUrl.searchParams.get('extended'), 'true');
  assert.equal(quoteUrl.searchParams.has('debug'), false);

  const candles = buildUpstreamUrl({
    mdPath: 'stocks/candles/D/amd/',
    searchParams: new URLSearchParams({ countback: '260', maxage: '1h' }),
    env,
  });
  const candleUrl = new URL(candles.url);
  assert.equal(candleUrl.pathname, '/v1/stocks/candles/D/AMD/');
  assert.equal(candleUrl.searchParams.get('countback'), '260');
  assert.equal(candleUrl.searchParams.get('maxage'), '1h');

  for (const resolution of ['W', 'M', 'H', '1D', '1W', '1M']) {
    const built = buildUpstreamUrl({
      mdPath: 'stocks/candles/' + resolution + '/msft',
      searchParams: new URLSearchParams(),
      env,
    });
    assert.equal(new URL(built.url).pathname, '/v1/stocks/candles/' + resolution + '/MSFT/');
  }

  const earn = buildUpstreamUrl({
    mdPath: 'stocks/earnings/nvda/',
    searchParams: new URLSearchParams({ from: '2026-04-01', to: '2026-07-30', mode: 'cached' }),
    env,
  });
  const earnUrl = new URL(earn.url);
  assert.equal(earnUrl.pathname, '/v1/stocks/earnings/NVDA/');
  assert.equal(earnUrl.searchParams.get('from'), '2026-04-01');
  assert.equal(earnUrl.searchParams.get('mode'), 'cached');
  assert.equal(earnUrl.searchParams.get('token'), 'MD_SUPER_SECRET');

  const blocked = [
    'stocks/candles/5/AAPL/',
    'stocks/quotes/AAPL/extra',
    'stocks/earnings/',
    'options/chain/../../../etc',
    'https://evil.example/',
  ];
  for (const mdPath of blocked) {
    const built = buildUpstreamUrl({ mdPath, searchParams: new URLSearchParams({ token: 'x' }), env });
    assert.ok(built.error, mdPath);
    assert.equal(JSON.stringify(built).includes('MD_SUPER_SECRET'), false);
  }
});

test('findBestExpiry prefers a 29-DTE 3rd-Friday monthly over a 36-DTE weekly', () => {
  const now = new Date(Date.UTC(2026, 11, 17, 15));
  // 2027-01-15 is the 3rd Friday, 29 DTE. 2027-01-22 is the 4th Friday, 36 DTE.
  const picked = findBestExpiry(['2027-01-22', '2027-01-15'], 30, 45, { now });
  assert.equal(picked, '2027-01-15');

  // Thursday settlement (28 DTE) is the same monthly and still beats the weekly.
  assert.equal(findBestExpiry(['2027-01-22', '2027-01-14'], 30, 45, { now }), '2027-01-14');

  // The grace window is only for the standard 30–45 scan, so a 29-DTE monthly
  // stays outside a 30–50 window and the 36-DTE weekly remains the pick.
  assert.equal(findBestExpiry(['2027-01-22', '2027-01-15'], 30, 50, { now }), '2027-01-22');

  // Outside the 27-DTE floor, the monthly loses to the weekly inside 30–45.
  const later = new Date(Date.UTC(2026, 11, 20, 15));
  assert.equal(findBestExpiry(['2027-01-15', '2027-01-25'], 30, 45, { now: later }), '2027-01-25');

  assert.equal(findBestExpiry(['2027-01-15'], 30, 45, { now, preferMonthly: true }), '2027-01-15');
});
