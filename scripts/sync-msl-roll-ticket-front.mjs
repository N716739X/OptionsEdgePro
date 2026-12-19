/**
 * Sync msl-roll-ticket.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'msl-roll-ticket.mjs'), 'utf8');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');

const fnRenames = [
  ['formatTicketStrike', 'mrtFormatStrike'],
  ['formatTosExpiry', 'mrtTosExpiry'],
  ['rollTicketNetPerShare', 'mrtRollNetPerShare'],
  ['formatRollTicketPlainText', 'mrtPlainTicket'],
  ['formatRollTicketTosLine', 'mrtTosTicket'],
  ['buildRollTicketSpec', 'mrtBuildTicketSpec'],
];

for (const [from, to] of fnRenames) {
  mjs = mjs.replace(new RegExp(`^export function ${from}\\b`, 'gm'), `function ${to}`);
}
for (const [from, to] of fnRenames) {
  if (from === to) continue;
  mjs = mjs.replace(new RegExp(`\\b${from}\\b`, 'g'), to);
}
mjs = mjs
  .replace(/^export const /gm, 'var ')
  .replace(/^function num\(v\)[\s\S]*?^}\n\n/gm, '')
  .replace(/\bnum\(/g, 'hmNum(')
  .replace(/\bfunction spreadKind\b[\s\S]*?^}\n\n/gm, '')
  .replace(/\bspreadKind\(/g, 'mrtSpreadKind(')
  .replace(/\bconst /g, 'var ')
  .replace(/\blet /g, 'var ');

const spreadKindFn = `function mrtSpreadKind(spec) {
  var expC = String(spec.expiryClose || spec.expiry || '').slice(0, 10);
  var expO = String(spec.expiryOpen || spec.expiry || '').slice(0, 10);
  if (!expC || !expO || expC === expO) return 'VERTICAL';
  var k1 = hmNum(spec.closeStrike);
  var k2 = hmNum(spec.openStrike);
  if (k1 != null && k2 != null && Math.abs(k1 - k2) < 0.001) return 'CALENDAR';
  return 'DIAGONAL';
}
`;

const block =
  '/* MSL_ROLL_TICKET_SYNC_START — scripts/sync-msl-roll-ticket-front.mjs */\n' +
  spreadKindFn +
  mjs.trim() +
  '\n/* MSL_ROLL_TICKET_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* MSL_ROLL_TICKET_SYNC_START[\s\S]*?\/\* MSL_ROLL_TICKET_SYNC_END \*\//;
const anchor = '/* MSL_ROLL_VERDICT_SYNC_START';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('MSL_ROLL_VERDICT_SYNC anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}

const glue = `
var _rollTicketCopyStore = {};
var _rollTicketCopySeq = 0;
function stashRollTicketCopy(plain, tos) {
  var id = 'rt' + (++_rollTicketCopySeq);
  _rollTicketCopyStore[id] = { plain: plain, tos: tos };
  return id;
}
function copyRollTicketKind(id, kind, btn) {
  var row = _rollTicketCopyStore[id];
  if (!row) return;
  var text = kind === 'tos' ? row.tos : row.plain;
  copyMrText(text, btn);
}
`;

if (!html.includes('function stashRollTicketCopy')) {
  const ins = html.indexOf('function copyMrText(text, btn)');
  if (ins < 0) throw new Error('copyMrText anchor missing');
  html = html.slice(0, ins) + glue + html.slice(ins);
}

writeFileSync(htmlPath, html);
console.log('Synced msl-roll-ticket into marketwatch-dev.html');