/**
 * Sync dashboard-score-badges.mjs into marketwatch-dev.html.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let mjs = readFileSync(join(root, 'dashboard-score-badges.mjs'), 'utf8');
mjs = mjs.replace(/^\/\*\*[\s\S]*?\*\/\n\n/m, '');
mjs = mjs
  .replace(/^export function normalizeDashboardErrorLabel/gm, 'function dashScoreNormErr')
  .replace(/^export function normalizeLeapsChainErrorLabel/gm, 'function dashScoreNormLeapsErr')
  .replace(/^export function dashboardStrategyErrorBadge/gm, 'function dashScoreStrategyBadge')
  .replace(/\bnormalizeDashboardErrorLabel\(/g, 'dashScoreNormErr(')
  .replace(/\bnormalizeLeapsChainErrorLabel\(/g, 'dashScoreNormLeapsErr(')
  .replace(/^export /gm, '')
  .replace(/\bconst /g, 'var ');

const block =
  '/* DASHBOARD_SCORE_BADGES_SYNC_START — scripts/sync-dashboard-score-badges-front.mjs */\n' +
  mjs.trim() +
  '\n/* DASHBOARD_SCORE_BADGES_SYNC_END */\n';

const htmlPath = join(root, 'marketwatch-dev.html');
let html = readFileSync(htmlPath, 'utf8');
const markerRe = /\/\* DASHBOARD_SCORE_BADGES_SYNC_START[\s\S]*?\/\* DASHBOARD_SCORE_BADGES_SYNC_END \*\//;
if (markerRe.test(html)) {
  html = html.replace(markerRe, () => block.trimEnd());
} else {
  const anchor = 'function buildColCard(ticker, d, strategy, rank, isBestTrade, compact)';
  const idx = html.indexOf(anchor);
  if (idx < 0) throw new Error('buildColCard anchor missing');
  html = html.slice(0, idx) + block + html.slice(idx);
}
writeFileSync(htmlPath, html);
console.log('Synced dashboard score badges front block');