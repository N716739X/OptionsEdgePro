import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildRollTicketSpec,
  formatRollTicketPlainText,
  formatRollTicketTosLine,
  formatTosExpiry,
} from '../msl-roll-ticket.mjs';

test('formatTosExpiry uses DD MMM YY uppercase', () => {
  assert.equal(formatTosExpiry('2028-12-15'), '15 DEC 28');
});

test('call debit vertical roll plain text and TOS', () => {
  const spec = buildRollTicketSpec({
    ticker: 'slv',
    right: 'call',
    closeStrike: 55,
    openStrike: 50,
    expiry: '2028-12-15',
    amountPerShare: 1.2,
    isCredit: false,
    label: 'Call roll',
  });
  const plain = formatRollTicketPlainText(spec);
  assert.match(plain, /SLV — Call roll/);
  assert.match(plain, /SELL TO CLOSE 2028-12-15 \$55 CALL/);
  assert.match(plain, /BUY TO OPEN 2028-12-15 \$50 CALL/);
  assert.match(plain, /Net DEBIT \$1\.20\/share/);
  assert.match(plain, /Reference only — Not advice\./);
  const tos = formatRollTicketTosLine(spec);
  assert.equal(tos, 'BUY +1 VERTICAL SLV 100 15 DEC 28 50/55 CALL @1.20 LMT');
});

test('put credit vertical roll', () => {
  const spec = buildRollTicketSpec({
    ticker: 'SKHY',
    right: 'put',
    closeStrike: 145,
    openStrike: 110,
    expiry: '2028-12-15',
    amountPerShare: 1.2,
    isCredit: true,
  });
  const tos = formatRollTicketTosLine(spec);
  assert.equal(tos, 'SELL -1 VERTICAL SKHY 100 15 DEC 28 110/145 PUT @1.20 LMT');
  const plain = formatRollTicketPlainText(spec);
  assert.match(plain, /Net CREDIT/);
});

test('calendar roll when expiries differ same strike', () => {
  const spec = buildRollTicketSpec({
    ticker: 'AAPL',
    right: 'call',
    closeStrike: 150,
    openStrike: 150,
    expiry: '2026-01-17',
    expiryOpen: '2026-02-21',
    amountPerShare: 2.5,
    isCredit: false,
    quantity: 1,
  });
  const tos = formatRollTicketTosLine(spec);
  assert.match(tos, /^BUY \+1 CALENDAR AAPL 100 17 JAN 26 21 FEB 26 150 CALL @2\.50 LMT$/);
});

test('diagonal roll when expiries and strikes differ', () => {
  const spec = buildRollTicketSpec({
    ticker: 'NVDA',
    right: 'put',
    closeStrike: 100,
    openStrike: 90,
    expiry: '2026-03-20',
    expiryOpen: '2026-06-19',
    amountPerShare: 0.85,
    isCredit: false,
    quantity: 2,
  });
  const tos = formatRollTicketTosLine(spec);
  assert.match(tos, /^BUY \+2 DIAGONAL NVDA 100 20 MAR 26 19 JUN 26 90\/100 PUT @0\.85 LMT$/);
  const plain = formatRollTicketPlainText(spec);
  assert.match(plain, /Quantity: 2 contracts/);
});