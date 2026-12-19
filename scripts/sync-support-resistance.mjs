#!/usr/bin/env node
/**
 * Inject shared support/resistance helpers into marketwatch-dev.html.
 * Run after editing support-resistance.mjs: node scripts/sync-support-resistance.mjs
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const htmlPath = join(root, 'marketwatch-dev.html');
const modulePath = join(root, 'support-resistance.mjs');

const START = '/* SUPPORT_RESISTANCE_SHARED_START */';
const END = '/* SUPPORT_RESISTANCE_SHARED_END */';

let src = readFileSync(modulePath, 'utf8');
src = src.replace(/^import\s+.*from\s+['"].*['"];?\s*\n/gm, '');
src = src.replace(/^\/\*\*[\s\S]*?\*\/\s*\n/gm, '');
src = src.replace(/^\/\/.*\n/gm, '');
src = src.replace(/^export const /gm, 'const ');
src = src.replace(/^export async function /gm, 'async function ');
src = src.replace(/^export function /gm, 'function ');

// Worker-only loader stays in support-resistance.mjs; browser gets Front wrapper below.
src = src.replace(/\nconst FOUR_H_CANDLE_COUNTBACK = [\s\S]*?async function loadFourHourExtendedCandles[\s\S]*?return null;\n}\n\n/, '\n');

const frontLoader = `
const FOUR_H_CANDLE_COUNTBACK = 300;
async function loadFourHourExtendedCandlesFront(ticker) {
  var sym = String(ticker || '').toUpperCase();
  try {
    var raw = await fetchMD('stocks/candles/4H/' + sym + '/', { extended: 'true', countback: String(FOUR_H_CANDLE_COUNTBACK) }, { soft: true });
    var sorted = sortCandleArrays(raw);
    if (sorted && sorted.c.length >= PIVOT_WING_4H * 2 + 5) {
      return { h: sorted.h, l: sorted.l, c: sorted.c, t: sorted.t, via: '4H' };
    }
  } catch (e) { if (e && e.billing) throw e; }
  try {
    var raw1 = await fetchMD('stocks/candles/1H/' + sym + '/', { extended: 'true', countback: '1200' }, { soft: true });
    var agg = aggregate1hTo4h(raw1);
    if (agg && agg.c.length >= PIVOT_WING_4H * 2 + 5) {
      return { h: agg.h, l: agg.l, c: agg.c, t: agg.t, via: '1H-agg' };
    }
  } catch (e2) { if (e2 && e2.billing) throw e2; }
  return null;
}
function resolveLauraLevelsFront(opts) {
  return resolveLauraLevels({
    price: opts.price,
    fourHour: opts.fourHour,
    sma200: opts.sma200,
    ema50: opts.ema50,
    ema100: opts.ema100,
    week52H: opts.week52H,
    week52L: opts.week52L,
    dailyHighs: opts.dailyHighs,
    dailyLows: opts.dailyLows,
    swingLevelsFn: swingLevels,
    ccFixedResistanceFn: ccFixedResistance,
  });
}
`;

const block = [
  START,
  '// Synced from support-resistance.mjs — do not edit by hand; run scripts/sync-support-resistance.mjs',
  src.trim(),
  frontLoader.trim(),
  END,
].join('\n');

let html = readFileSync(htmlPath, 'utf8');
const re = new RegExp(START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '[\\s\\S]*?' + END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
if (!re.test(html)) {
  const insertAfter = '/* MR_4H_SCHEDULE_SHARED_END */';
  if (!html.includes(insertAfter)) {
    console.error('MR end marker missing');
    process.exit(1);
  }
  html = html.replace(insertAfter, () => insertAfter + '\n' + block);
} else {
  html = html.replace(re, () => block);
}
writeFileSync(htmlPath, html);
console.log('Synced support/resistance into marketwatch-dev.html');