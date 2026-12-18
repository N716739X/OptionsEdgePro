import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  buildCcYourTradeText,
  buildCspYourTradeText,
  liveMrScore,
  latestClosedUs4hBarOpenMs,
  gradeFromParts,
  ccParts,
} from '../worker.js';

test('CC READY verdict and ticket when grade A and ENTRY READY', () => {
  const now = Date.now();
  const folded = liveMrScore({
    structureScore: 6, structureTotal: 6, mr: 2.2, direction: 'call',
    mrRecord: { value: 2.2, updatedAt: now, barKey: latestClosedUs4hBarOpenMs(now) },
    entryBlocked: { upDayFail: false, strikeTooClose: false },
  });
  const graded = gradeFromParts(ccParts({
    mrPass: true, resist: true, earn: true, dte: true,
  }), true, []);
  assert.equal(graded.grade, 'A');
  assert.equal(folded.action, 'ENTRY READY');
  const trade = buildCcYourTradeText({
    ticker: 'AMD', expiry: '2027-01-22', dte: 35,
    scoredStrike: 525, spot: 511.3, resistance: 514.61,
    strikes: [510, 515, 520, 525], mids: [1, 1, 1, 2.5],
    snap: {
      grade: graded.grade, action: folded.action, structPct: 1,
      hasMr: true, mrPass: true, mrStale: false, mr: 2.2,
      upDayFail: false, strikeTooClose: false,
    },
    buybackLo: 0.25, buybackHi: 0.5,
  });
  assert.equal(trade.verdict.key, 'READY');
  assert.match(trade.verdict.line, /READY: place this trade/);
  assert.match(trade.order, /Sell to open 1 AMD/);
  assert.match(trade.order, /\$525/);
  assert.match(trade.exit, /buy-to-close/);
});

test('AMD-like CC WAIT substitutes $525 when scorecard strike is under 2% OTM', () => {
  const chain = [500, 510, 515, 520, 525];
  const mids = [4, 3, 2.5, 2.2, 1.85];
  const trade = buildCcYourTradeText({
    ticker: 'AMD', expiry: '2027-01-22', dte: 35,
    scoredStrike: 515, spot: 511.3, resistance: 514.61,
    strikes: chain, mids,
    snap: {
      grade: 'B', action: 'WAIT FOR MR', structPct: 0.75,
      hasMr: true, mrStale: false, mrPass: false, mr: 1.36,
      upDayFail: false, strikeTooClose: true,
    },
    buybackLo: 0.18, buybackHi: 0.36,
  });
  assert.equal(trade.verdict.key, 'WAIT');
  assert.match(trade.wait, /\+2 \(deeply overbought\)/);
  assert.match(trade.wait, /\+1\.36/);
  assert.match(trade.order, /\$525/);
  assert.doesNotMatch(trade.order, /\$515 Call/);
  assert.match(trade.substitutionNote, /525/);
});

test('CSP SKIP when structure fails badly', () => {
  const trade = buildCspYourTradeText({
    ticker: 'MU', expiry: '2026-02-20', dte: 38, strike: 90, premium: 1.2,
    cashSecured: 9000,
    snap: {
      grade: 'F', action: null, structPct: 0.25,
      hasMr: true, mrPass: false, mrStale: false, mr: 0.5,
    },
    acq: false, buybackLo: 0.12, buybackHi: 0.24,
  });
  assert.equal(trade.verdict.key, 'SKIP');
  assert.match(trade.order, /Sell to open 1 MU/);
});

test('marketwatch-dev.html embeds YOUR TRADE helpers and box renderer', () => {
  const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  assert.match(dev, /YOUR_TRADE_TICKET_FRONT_START/);
  assert.match(dev, /function renderYourTradeBoxHtml/);
  assert.match(dev, /renderYourTradeBoxHtml\(buildCcYourTradeText/);
  assert.match(dev, /your-trade-box/);
});