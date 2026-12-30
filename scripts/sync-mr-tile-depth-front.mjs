/**
 * Sync mr-tile-depth.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'mr-tile-depth.mjs'), 'utf8');
mjs = mjs.replace(/^import[\s\S]*?from '[^']+';?\n\n/m, '');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');

const replacers = [
  [/^export const MR_TILE_SMA_TOUCH_PCT/gm, 'const MR_TILE_SMA_TOUCH_PCT'],
  [/^export const MR_TILE_SUPPORT_TOUCH_PCT/gm, 'const MR_TILE_SUPPORT_TOUCH_PCT'],
  [/^export function priceAtSupportOrSma/gm, 'function priceAtSupportOrSma'],
  [/^export const MR_TILE_DEPTH_TOOLTIP/gm, 'const MR_TILE_DEPTH_TOOLTIP'],
  [/^export function classifyMrTileDepth/gm, 'function classifyMrTileDepth'],
  [/^export function mrTileDepthCssClass/gm, 'function mrTileDepthCssClass'],
  [/^export function mrTileDepthColor/gm, 'function mrTileDepthColor'],
  [/^function num\(/gm, 'function mrTileNum('],
  [/\bnum\(/g, 'mrTileNum('],
];

for (const [re, to] of replacers) mjs = mjs.replace(re, () => to);

const block =
  '/* MR_TILE_DEPTH_SYNC_START — scripts/sync-mr-tile-depth-front.mjs */\n' +
  mjs.trim() +
  '\n/* MR_TILE_DEPTH_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* MR_TILE_DEPTH_SYNC_START[\s\S]*?\/\* MR_TILE_DEPTH_SYNC_END \*\//;
const anchor = '/* HOLDING_MR_SYNC_END */';
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('HOLDING_MR_SYNC_END anchor missing');
  const insertAt = idx + anchor.length;
  html = html.slice(0, insertAt) + '\n' + block + html.slice(insertAt);
}
writeFileSync(htmlPath, html);
console.log('Synced mr-tile-depth into marketwatch-dev.html');