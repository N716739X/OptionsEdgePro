/**
 * Build a static preview page for YOUR TRADE Big Numbers boxes (screenshot harness).
 */
import { writeFileSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildCcYourTradeText,
  buildCspYourTradeText,
  buildMslYourTradeText,
} from '../worker.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

function escHtml(s) {
  if (!s) return '';
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function renderTile(t) {
  let h = `<div class="yt-t${t.highlight ? ' yt-t-hi' : ''}">`;
  h += `<div class="yt-k">${escHtml(t.key)}</div>`;
  if (t.multiline) {
    h += '<div class="yt-big yt-big-legs">';
    for (const ln of t.multiline) {
      h += `<div><span class="yt-side">${ln.side}</span> <span class="yt-cyan">${ln.strike}</span> <span class="yt-u">${ln.leg}</span></div>`;
    }
    h += '</div>';
  } else if (t.strike) {
    h += `<div class="yt-big"><span class="yt-cyan">${t.strike}</span> <span class="yt-u">${t.leg}</span></div>`;
  } else if (t.dateMain) {
    h += `<div class="yt-big">${t.dateMain}${t.dateUnit ? ` <span class="yt-u">${t.dateUnit}</span>` : ''}</div>`;
  } else {
    h += `<div class="yt-big${t.highlight ? ' yt-green' : ''}">${t.amount || '—'}</div>`;
  }
  h += `<div class="yt-ts">${escHtml(t.sub || '')}</div></div>`;
  return h;
}

function renderBox(trade) {
  const vk = trade.verdict.key;
  const vCls = vk === 'READY' ? 'yt-ready' : vk === 'SKIP' ? 'yt-skip' : 'yt-wait';
  const pillCls = vk === 'READY' ? 'yt-pill-g' : vk === 'SKIP' ? 'yt-pill-r' : 'yt-pill-w';
  const pillLabel = vk === 'READY' ? 'Ready' : vk === 'SKIP' ? 'Skip' : 'Wait';
  let whyBody = '';
  if (trade.wait) whyBody += `<p>${trade.wait}</p>`;
  whyBody += `<p><strong>Order:</strong> ${trade.order}</p>`;
  if (trade.substitutionNote) whyBody += `<p class="yt-muted">${trade.substitutionNote}</p>`;
  whyBody += `<p>${trade.exit}</p>`;

  let h = `<div class="yt-box ${vCls}">`;
  h += '<div class="yt-lbl">Your Trade</div>';
  h += `<div class="yt-head"><span class="yt-pill ${pillCls}"><span class="yt-dot"></span>${pillLabel}</span>`;
  h += `<span class="yt-hsep">·</span><span class="yt-htext">${escHtml(trade.headline)}</span>`;
  if (trade.headlineSub) h += `<span class="yt-hsub">${escHtml(trade.headlineSub)}</span>`;
  h += '</div><div class="yt-tiles">';
  for (const t of trade.tiles) h += renderTile(t);
  h += '</div><div class="yt-foot">';
  h += `<details class="yt-why"><summary>Why? ▸</summary><div class="yt-why-body">${whyBody}</div></details>`;
  if (trade.substitutionFootnote) h += `<span class="yt-fnote yt-muted">${trade.substitutionFootnote}</span>`;
  h += `<span class="yt-exit">${trade.exitShort || trade.exit}</span>`;
  h += '</div></div>';
  return h;
}

const alabWait = buildCcYourTradeText({
  ticker: 'ALAB', expiry: '2027-01-22', dte: 35,
  scoredStrike: 240, spot: 239, resistance: 238,
  strikes: [235, 240, 245, 250], mids: [18, 15, 23.43, 12],
  snap: {
    grade: 'B', action: 'WAIT FOR MR', structPct: 0.75,
    hasMr: true, mrStale: false, mrPass: true, mr: 2.5,
    upDayFail: true, strikeTooClose: true,
  },
  buybackLo: 2.6, buybackHi: 5.19,
});

const cspReady = buildCspYourTradeText({
  ticker: 'AMD', expiry: '2027-01-22', dte: 35, strike: 480, premium: 8.5,
  cashSecured: 48000,
  snap: {
    grade: 'A', action: 'ENTRY READY', structPct: 1,
    hasMr: true, mrPass: true, mrStale: false, mr: -2.3,
  },
  acq: false, buybackLo: 0.85, buybackHi: 1.7,
});

const mslWait = buildMslYourTradeText({
  ticker: 'PLTR', expiry: '2027-01-15', dte: 400,
  callStrike: 135, callMid: 75, soldPutStrike: 105, soldPutMid: 12,
  boughtPutStrike: 75, boughtPutMid: 3,
  putSpreadCredit: 9, netDebit: 66,
  snap: {
    grade: 'B', action: 'WAIT FOR MR', structPct: 0.8,
    hasMr: true, mrPass: false, mrStale: false, mr: -1.2,
  },
});

const devHtml = readFileSync(join(root, 'marketwatch-dev.html'), 'utf8');
const cssMatch = devHtml.match(/\/\* YOUR TRADE — Big Numbers layout \*\/[\s\S]*?@media \(max-width: 699px\) \{\s*\.yt-exit[\s\S]*?\}\s*\}/);
const ytCss = cssMatch ? cssMatch[0] : '';

const page = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><title>YOUR TRADE preview</title>
<style>
body { margin: 24px; font-family: system-ui, sans-serif; background: #050508; color: #eee; }
h2 { font-size: 14px; color: #a08cc8; margin: 28px 0 10px; letter-spacing: 0.08em; text-transform: uppercase; }
.wrap { max-width: 920px; }
${ytCss}
</style></head><body><div class="wrap">
<h2>ALAB covered call · WAIT (mockup)</h2>
${renderBox(alabWait)}
<h2>AMD cash-secured put · READY</h2>
${renderBox(cspReady)}
<h2>PLTR MSL · WAIT</h2>
${renderBox(mslWait)}
</div></body></html>`;

const outHtml = join(root, 'test/fixtures/your-trade-preview.html');
writeFileSync(outHtml, page);
console.log('Wrote', outHtml);