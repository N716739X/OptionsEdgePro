#!/usr/bin/env node
/**
 * Inject shared MR 4H schedule helpers into marketwatch-dev.html (Front-suffixed names).
 * Run after editing mr-4h-schedule.mjs: node scripts/sync-mr-4h-schedule.mjs
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const htmlPath = join(root, 'marketwatch-dev.html');
const modulePath = join(root, 'mr-4h-schedule.mjs');

const START = '/* MR_4H_SCHEDULE_SHARED_START */';
const END = '/* MR_4H_SCHEDULE_SHARED_END */';

let src = readFileSync(modulePath, 'utf8');
src = src.replace(/^\/\/.*\n/gm, '');
src = src.replace(/^export /gm, '');

const frontAliases = `
function isMrStaleFront(mrRecord, nowMs) { return isMrStale(mrRecord, nowMs); }
function formatMrPendingCtFront(nowMs) { return formatMrPendingCt(nowMs); }
function formatMrCandleTimeFront(mrRec) { return formatMrCandleCloseCt(mrRec); }
`;

const block = [
  START,
  '// Synced from mr-4h-schedule.mjs — do not edit by hand; run scripts/sync-mr-4h-schedule.mjs',
  src.trim(),
  frontAliases.trim(),
  END,
].join('\n');

let html = readFileSync(htmlPath, 'utf8');
const re = new RegExp(START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '[\\s\\S]*?' + END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
if (!re.test(html)) {
  console.error('Markers not found in marketwatch-dev.html — add', START, 'and', END);
  process.exit(1);
}
html = html.replace(re, () => block);
writeFileSync(htmlPath, html);
console.log('Synced MR 4H schedule into marketwatch-dev.html');