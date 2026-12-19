/**
 * Sync holding-strategies.mjs matcher loop into marketwatch-dev.html (groupHoldingsByStrategyFront).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const mjs = readFileSync(join(root, 'holding-strategies.mjs'), 'utf8');
const start = mjs.indexOf('function slPairRank');
const end = mjs.indexOf('export function groupHoldingsByStrategy');
if (start < 0 || end < 0) throw new Error('slice anchors missing in holding-strategies.mjs');
let chunk = mjs.slice(start, end);

const replacers = [
  [/\bfunction slPairRank/g, 'function hmSlPairRank'],
  [/\bfunction betterSlRank/g, 'function hmBetterSlRank'],
  [/\bfunction matchSl/g, 'function hmMatchSl'],
  [/\bfunction matchMsl/g, 'function hmMatchMsl'],
  [/\bfunction matchCollar/g, 'function hmMatchCollar'],
  [/\bfunction matchCc/g, 'function hmMatchCc'],
  [/\bfunction matchCsp/g, 'function hmMatchCsp'],
  [/\bnum\(/g, 'n('],
  [/\babsUnits\(/g, 'function(x){return Math.abs(n(x)||0);}('],
];

for (const [re, to] of replacers) chunk = chunk.replace(re, to);

const loopStart = mjs.indexOf('// Same-strike SL first');
const loopEnd = mjs.indexOf('break;\n    }', loopStart);
let loopChunk = mjs.slice(loopStart, loopEnd + 'break;'.length);
loopChunk = loopChunk
  .replace(/const slSame = matchSl\(pool, true\)/g, 'var slSame = hmMatchSl(pool, true)')
  .replace(/const msl = matchMsl\(pool\)/g, 'var msl = hmMatchMsl(pool)')
  .replace(/const sl = matchSl\(pool, false\)/g, 'var sl = hmMatchSl(pool, false)')
  .replace(/const collar = matchCollar\(pool\)/g, 'var collar = hmMatchCollar(pool)')
  .replace(/const cc = matchCc\(pool\)/g, 'var cc = hmMatchCc(pool)')
  .replace(/const csp = matchCsp\(pool\)/g, 'var csp = hmMatchCsp(pool)')
  .replace(/const legs = \[/g, 'var legs = [')
  .replace(/for \(const \{ leg, units \} of legs\) consume/g, 'legs.forEach(function(row){ consume(pool, row.leg, row.units); }); void 0; /* was */ for (const x of legs) consume')
  .replace(/for \(const \{ leg, units \} of legs\) consume/g, 'legs.forEach(function(row){ consume(pool, row.leg, row.units); });');

const block =
  '/* HOLDING_STRATEGIES_SYNC_START — scripts/sync-holding-strategies-front.mjs */\n' +
  chunk.trim() + '\n' +
  '/* HOLDING_STRATEGIES_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* HOLDING_STRATEGIES_SYNC_START[\s\S]*?\/\* HOLDING_STRATEGIES_SYNC_END \*\//;
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else if (html.includes('function hmMatchSl(pool')) {
  console.log('Skipped holding-strategies sync: hand-maintained matchers (add SYNC markers to enable)');
  process.exit(0);
} else {
  const anchor = 'function groupHoldingsByStrategyFront(holdings) {';
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('groupHoldingsByStrategyFront anchor missing');
  let matchSlIdx = html.indexOf('function hmSlPairRank', idx);
  if (matchSlIdx < 0) matchSlIdx = html.indexOf('function matchSl(pool)', idx);
  let matchCspEnd = html.indexOf('function hmMatchCsp(pool)', idx);
  if (matchCspEnd < 0) matchCspEnd = html.indexOf('function matchCsp(pool)', matchSlIdx);
  const closeMatchCsp = html.indexOf('\n  }\n  var groups', matchCspEnd);
  if (matchSlIdx < 0 || matchCspEnd < 0 || closeMatchCsp < 0) throw new Error('matcher block not found in groupHoldingsByStrategyFront');
  html = html.slice(0, matchSlIdx) + block + html.slice(closeMatchCsp + 1);
}

writeFileSync(htmlPath, html);
console.log('Synced holding-strategies matchers into marketwatch-dev.html');