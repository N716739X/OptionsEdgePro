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
for (const [re, to] of [
  [/^const BROKER_MONTHS/m, 'var BROKER_MONTHS'],
  [/^export function /gm, 'function '],
  [/\bfunction ticketMoney\b/g, 'function ticketMoneyFront'],
  [/\bfunction ticketStrikeMoney\b/g, 'function ticketStrikeMoneyFront'],
  [/\bticketMoney\(/g, 'ticketMoneyFront('],
  [/\bticketStrikeMoney\(/g, 'ticketStrikeMoneyFront('],
  [/\bccStrikeTooClose\(/g, 'ccStrikeTooCloseFront('],
  [/\bccStrikeTooCloseSuggestion\(/g, 'ccStrikeTooCloseSuggestionFront('],
  [/\bpickCoveredCallStrike\(/g, 'pickCcStrike('],
  [/\bnearestListedCallStrikeAtOrAbove\(/g, 'nearestListedCallStrikeAtOrAboveFront('],
]) chunk = chunk.replace(re, () => to);

// Plain string — not a template literal (would interpolate ${...} from chunk neighbors if ever merged wrongly).
const extra = `
function expiryDisplayBroker(isoDate) {
  return expiryDisplay(isoDate);
}
function analyzerTradeSnapFront(fold, mrCtx, strategy, extra) {
  extra = extra || {};
  var structPct = fold.structTotal > 0 ? fold.structScore / fold.structTotal : 0;
  var snap = {
    grade: fold.grade,
    structPct: structPct,
    structureStrong: structPct >= 0.70,
    hasMr: mrCtx.mr != null,
    mrPass: mrCtx.aPass != null ? mrCtx.aPass : mrCtx.pass,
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
function yourTradeEscHtml(s) {
  if (!s) return '';
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function renderYourTradeTileFront(t) {
  var h = '<div class="yt-t' + (t.highlight ? ' yt-t-hi' : '') + '">';
  h += '<div class="yt-k">' + yourTradeEscHtml(t.key) + '</div>';
  if (t.multiline) {
    h += '<div class="yt-big yt-big-legs">';
    for (var i = 0; i < t.multiline.length; i++) {
      var ln = t.multiline[i];
      h += '<div><span class="yt-side">' + ln.side + '</span> <span class="yt-cyan">' + ln.strike + '</span> <span class="yt-u">' + ln.leg + '</span></div>';
    }
    h += '</div>';
  } else if (t.strike) {
    h += '<div class="yt-big"><span class="yt-cyan">' + t.strike + '</span> <span class="yt-u">' + t.leg + '</span></div>';
  } else if (t.dateMain) {
    h += '<div class="yt-big">' + t.dateMain + (t.dateUnit ? ' <span class="yt-u">' + t.dateUnit + '</span>' : '') + '</div>';
  } else {
    h += '<div class="yt-big' + (t.highlight ? ' yt-green' : '') + '">' + (t.amount || '—') + '</div>';
  }
  h += '<div class="yt-ts">' + yourTradeEscHtml(t.sub || '') + '</div></div>';
  return h;
}
function renderYourTradeBoxHtml(trade) {
  if (!trade || !trade.order) return '';
  var vk = trade.verdict.key;
  var vCls = vk === 'READY' ? 'yt-ready' : (vk === 'SKIP' ? 'yt-skip' : 'yt-wait');
  var pillCls = vk === 'READY' ? 'yt-pill-g' : (vk === 'SKIP' ? 'yt-pill-r' : 'yt-pill-w');
  var pillLabel = vk === 'READY' ? 'Ready' : (vk === 'SKIP' ? 'Skip' : 'Wait');
  var headline = trade.headline || 'place the trade';
  var whyBody = '';
  if (trade.whyExtra && trade.whyExtra.length) {
    for (var wi = 0; wi < trade.whyExtra.length; wi++) {
      var we = trade.whyExtra[wi];
      whyBody += '<p class="yt-why-extra"><span class="yt-why-xlbl">' + yourTradeEscHtml(we.label) + ':</span> ' +
        (we.html || yourTradeEscHtml(we.text || '')) + '</p>';
    }
  }
  if (trade.wait) whyBody += '<p>' + trade.wait + '</p>';
  whyBody += '<p><strong>Order:</strong> ' + trade.order + '</p>';
  if (trade.substitutionNote) whyBody += '<p class="yt-muted">' + trade.substitutionNote + '</p>';
  whyBody += '<p>' + trade.exit + '</p>';

  var h = '<div class="yt-box ' + vCls + '">';
  h += '<div class="yt-lbl">Your Trade</div>';
  h += '<div class="yt-head"><span class="yt-pill ' + pillCls + '"><span class="yt-dot"></span>' + pillLabel + '</span>';
  h += '<span class="yt-hsep">·</span><span class="yt-htext">' + yourTradeEscHtml(headline) + '</span>';
  if (trade.headlineSub) h += '<span class="yt-hsub">' + yourTradeEscHtml(trade.headlineSub) + '</span>';
  h += '</div><div class="yt-tiles">';
  if (trade.tiles) {
    for (var ti = 0; ti < trade.tiles.length; ti++) h += renderYourTradeTileFront(trade.tiles[ti]);
  }
  h += '</div>';
  if (trade.leapsCompareVisible) {
    h += '<p class="yt-leaps-compare" style="font-size:11px;color:var(--text-muted);margin:8px 0 0;padding:0 2px;line-height:1.4">' +
      yourTradeEscHtml(trade.leapsCompareVisible) + '</p>';
  }
  h += '<div class="yt-foot">';
  h += '<details class="yt-why"><summary>Why? ▸</summary><div class="yt-why-body">' + whyBody + '</div></details>';
  if (trade.substitutionFootnote) h += '<span class="yt-fnote yt-muted">' + trade.substitutionFootnote + '</span>';
  h += '<span class="yt-exit">' + (trade.exitShort || trade.exit) + '</span>';
  h += '</div></div>';
  return h;
}
`;

// Concatenate — never use a template literal here; chunk contains ${...} from worker templates.
const block = '/* YOUR_TRADE_TICKET_FRONT_START */\n' + chunk + extra + '/* YOUR_TRADE_TICKET_FRONT_END */\n';
const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const re = /\/\* YOUR_TRADE_TICKET_FRONT_START \*\/[\s\S]*?\/\* YOUR_TRADE_TICKET_FRONT_END \*\//;
if (re.test(html)) {
  // Replacement string must not use $' / $& — worker chunk contains return '$' + ...
  const inserted = block.trimEnd();
  html = html.replace(re, () => inserted);
} else {
  const anchor = "  return 'a higher strike at least ' + pct + '% OTM when one is listed';\n}\nfunction andPass(a, b) {";
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('anchor not found');
  const inserted = block.trimEnd();
  html = html.slice(0, idx) + "  return 'a higher strike at least ' + pct + '% OTM when one is listed';\n}\n" + inserted + html.slice(idx + anchor.length);
}
writeFileSync(htmlPath, html);
console.log('Synced YOUR TRADE front helpers');