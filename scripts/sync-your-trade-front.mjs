/**
 * Copy worker.js YOUR TRADE ticket helpers into marketwatch-dev.html (browser Front variants).
 * Uses string slice — not String.replace — so template-literal $ in the source is safe.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const w = readFileSync(join(root, 'worker.js'), 'utf8');
const start = w.indexOf('const BROKER_MONTHS');
const end = w.indexOf('export function fmtSignedPct');
let chunk = w.slice(start, end);
chunk = chunk.replace(/^const BROKER_MONTHS/m, 'var BROKER_MONTHS');
chunk = chunk.replace(/^export function /gm, 'function ');
chunk = chunk.replace(/\bfunction ticketMoney\b/g, 'function ticketMoneyFront');
chunk = chunk.replace(/\bfunction ticketStrikeMoney\b/g, 'function ticketStrikeMoneyFront');
chunk = chunk.replace(/\bticketMoney\(/g, 'ticketMoneyFront(');
chunk = chunk.replace(/\bticketStrikeMoney\(/g, 'ticketStrikeMoneyFront(');
chunk = chunk.replace(/\bccStrikeTooClose\(/g, 'ccStrikeTooCloseFront(');
chunk = chunk.replace(/\bccStrikeTooCloseSuggestion\(/g, 'ccStrikeTooCloseSuggestionFront(');
chunk = chunk.replace(/\bpickCoveredCallStrike\(/g, 'pickCcStrike(');
chunk = chunk.replace(/\bnearestListedCallStrikeAtOrAbove\(/g, 'nearestListedCallStrikeAtOrAboveFront(');

const extra = `
function analyzerTradeSnapFront(fold, mrCtx, strategy, extra) {
  extra = extra || {};
  var structPct = fold.structTotal > 0 ? fold.structScore / fold.structTotal : 0;
  var snap = {
    grade: fold.grade,
    structPct: structPct,
    structureStrong: structPct >= 0.70,
    hasMr: mrCtx.mr != null,
    mrPass: mrCtx.pass,
    mrStale: mrCtx.stale,
    mr: mrCtx.mr,
    mrPendingNote: mrCtx.pendingNote || '',
    upDayFail: extra.upDayFail === true,
    strikeTooClose: extra.strikeTooClose === true,
    entryBlocked: !!extra.entryBlocked,
  };
  snap.action = mrActionLabelFront(snap);
  return snap;
}
function renderYourTradeBoxHtml(trade) {
  if (!trade || !trade.order) return '';
  var vCls = trade.verdict.key === 'READY' ? 'your-trade-ready' : (trade.verdict.key === 'SKIP' ? 'your-trade-skip' : 'your-trade-wait');
  var h = '<div class="your-trade-box ' + vCls + '">' +
    '<div class="your-trade-title">YOUR TRADE</div>' +
    '<div class="your-trade-verdict">' + trade.verdict.line + '</div>';
  if (trade.wait) h += '<div class="your-trade-wait">' + trade.wait + '</div>';
  h += '<div class="your-trade-order"><strong>Order:</strong> ' + trade.order + '</div>';
  if (trade.substitutionNote) h += '<div class="your-trade-note">' + trade.substitutionNote + '</div>';
  h += '<div class="your-trade-exit"><strong>Exit:</strong> ' + trade.exit + '</div></div>';
  return h;
}
`;

const block = `/* YOUR_TRADE_TICKET_FRONT_START */\n${chunk}${extra}/* YOUR_TRADE_TICKET_FRONT_END */\n`;
const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const re = /\/\* YOUR_TRADE_TICKET_FRONT_START \*\/[\s\S]*?\/\* YOUR_TRADE_TICKET_FRONT_END \*\//;
if (re.test(html)) {
  html = html.replace(re, block.trimEnd());
} else {
  const anchor = "  return 'a higher strike at least ' + pct + '% OTM when one is listed';\n}\nfunction andPass(a, b) {";
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('anchor not found');
  html = html.slice(0, idx) + "  return 'a higher strike at least ' + pct + '% OTM when one is listed';\n}\n" + block + html.slice(idx + anchor.length);
}
writeFileSync(htmlPath, html);
console.log('Synced YOUR TRADE front helpers');