import { expect, test } from '@playwright/test';

const WATCHLIST = ['TSLA', 'NVDA', 'AMD', 'MRVL', 'PLTR', 'ALAB', 'AVGO', 'MU', 'GOOG'];

async function prepPage(page) {
  await page.addInitScript((list) => {
    if (!localStorage.getItem('oe_token')) localStorage.setItem('oe_token', 'e2e-test-token');
    if (!localStorage.getItem('owp-tickers')) localStorage.setItem('owp-tickers', JSON.stringify(list));
    if (!localStorage.getItem('owp-tab')) localStorage.setItem('owp-tab', 'dashboard');
  }, WATCHLIST);

  await page.route('**/auth/verify**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        valid: true,
        status: 'active',
        tier: 'ia',
        email: 'e2e@test.com',
      }),
    });
  });

  // Dashboard refresh hits the worker; stub so the strip test stays local and fast.
  await page.route('**/*workers.dev/**', async (route) => {
    if (route.request().url().includes('/auth/verify')) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ valid: true, status: 'active', tier: 'ia', email: 'e2e@test.com' }),
      });
    }
    await route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });
}

async function chipOrder(page) {
  return page.locator('#ticker-strip .ticker-chip').evaluateAll((els) =>
    els.map((e) => e.getAttribute('data-tk')),
  );
}

async function ensureStripReady(page) {
  await page.goto('/', { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#ticker-strip .ticker-chip[data-tk="TSLA"]');
  await page.waitForTimeout(800);
  const hidden = await page.evaluate(() =>
    document.getElementById('auth-overlay')?.classList.contains('hidden'),
  );
  if (!hidden) {
    await page.evaluate(() => document.getElementById('auth-overlay').classList.add('hidden'));
  }
  await expect(page.locator('.ticker-chip[data-tk="GOOG"]')).toHaveAttribute('draggable', 'true');
}

test('dragTo moves last chip before first and persists to localStorage', async ({ page }) => {
  await prepPage(page);
  await ensureStripReady(page);

  const before = await chipOrder(page);
  expect(before[0]).toBe('TSLA');
  expect(before[before.length - 1]).toBe('GOOG');

  await page.locator('.ticker-chip[data-tk="GOOG"]').dragTo(page.locator('.ticker-chip[data-tk="TSLA"]'));

  const after = await chipOrder(page);
  expect(after.indexOf('GOOG')).toBeLessThan(after.indexOf('TSLA'));
  expect(after.indexOf('GOOG')).toBe(0);

  const saved = await page.evaluate(() => JSON.parse(localStorage.getItem('owp-tickers') || '[]'));
  expect(saved[0]).toBe('GOOG');
});

test('page.mouse drag sequence reorders chips', async ({ page }) => {
  await prepPage(page);
  await ensureStripReady(page);

  const mu = page.locator('.ticker-chip[data-tk="MU"]');
  const amd = page.locator('.ticker-chip[data-tk="AMD"]');
  const muBox = await mu.boundingBox();
  const amdBox = await amd.boundingBox();
  expect(muBox).toBeTruthy();
  expect(amdBox).toBeTruthy();

  const sx = muBox.x + muBox.width / 2;
  const sy = muBox.y + muBox.height / 2;
  const ex = amdBox.x + amdBox.width / 2;
  const ey = amdBox.y + amdBox.height / 2;

  await page.mouse.move(sx, sy);
  await page.mouse.down();
  await page.mouse.move(ex, ey, { steps: 12 });
  await page.mouse.up();

  const after = await chipOrder(page);
  expect(after.indexOf('MU')).toBeLessThan(after.indexOf('AMD'));
});

test('reload keeps saved watchlist order', async ({ page }) => {
  await prepPage(page);
  await ensureStripReady(page);
  await page.locator('.ticker-chip[data-tk="GOOG"]').dragTo(page.locator('.ticker-chip[data-tk="TSLA"]'));
  await page.reload();
  await page.waitForSelector('#ticker-strip .ticker-chip[data-tk="GOOG"]');
  const afterReload = await chipOrder(page);
  expect(afterReload[0]).toBe('GOOG');
});