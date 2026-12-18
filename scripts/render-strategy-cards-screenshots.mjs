/**
 * Screenshots of compact CC watchlist cards (AMD, NVDA, TSLA) at desktop + phone widths.
 */
import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const artifacts = '/opt/cursor/artifacts';
mkdirSync(artifacts, { recursive: true });

const mockCard = (overrides) => ({
  loading: false,
  phase: 3,
  price: overrides.price,
  changePct: overrides.changePct,
  change: overrides.change,
  week52L: overrides.week52L,
  week52H: overrides.week52H,
  meanRev: overrides.meanRev,
  expirations: ['2027-01-22', '2027-02-19'],
  ccExpiry: '2027-01-22',
  ccDte: 35,
  dte: 35,
  cc_c1: true,
  cc_c2: true,
  cc_c3: overrides.cc_c3,
  cc_c4: true,
  cc_c5: true,
  cc_c6: true,
  cc_c7: true,
  ccStrike: overrides.ccStrike,
  resistance: overrides.resistance,
  atrSeries: [1.2, 1.4, 1.3, 1.5, 1.45, 1.48],
  ethMr: { value: overrides.meanRev, updatedAt: Date.now(), barKey: Date.now() - 3600000 },
});

const seeds = {
  AMD: mockCard({ price: 128.5, changePct: 1.24, change: 1.57, week52L: 76, week52H: 186, meanRev: 2.1, cc_c3: true, ccStrike: 135, resistance: 134 }),
  NVDA: mockCard({ price: 142.3, changePct: -0.82, change: -1.18, week52L: 86, week52H: 152, meanRev: 1.85, cc_c3: false, ccStrike: 150, resistance: 145 }),
  TSLA: mockCard({ price: 421.0, changePct: 0.45, change: 1.89, week52L: 212, week52H: 488, meanRev: -0.4, cc_c3: true, ccStrike: 440, resistance: 438 }),
};

const htmlPath = pathToFileURL(join(root, 'marketwatch-dev.html')).href;

async function primeCcPanel(page) {
  await page.evaluate((data) => {
    document.getElementById('auth-overlay').classList.add('hidden');
    tickers = ['AMD', 'NVDA', 'TSLA'];
    for (var tk in data) {
      if (Object.prototype.hasOwnProperty.call(data, tk)) cardData[tk] = data[tk];
    }
    document.querySelectorAll('.tab').forEach(function(t) { t.classList.remove('active'); });
    document.querySelectorAll('.panel').forEach(function(p) { p.classList.remove('active'); });
    document.querySelector('.tab[data-tab="cc"]').classList.add('active');
    document.getElementById('panel-cc').classList.add('active');
    renderMiniRankings('cc', 'NVDA');
  }, seeds);
  await page.waitForSelector('#mini-rankings-cc .col-card-compact');
}

const browser = await chromium.launch();
for (const [label, width] of [['desktop-1100', 1100], ['phone', 390]]) {
  const page = await browser.newPage();
  await page.setViewportSize({ width, height: 820 });
  await page.goto(htmlPath, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => typeof renderMiniRankings === 'function', { timeout: 120000 });
  await primeCcPanel(page);
  await page.locator('#mini-rankings-cc').screenshot({
    path: join(artifacts, `cc-watchlist-cards-${label}.png`),
  });
  await page.close();
}
await browser.close();
console.log('Saved screenshots to', artifacts);