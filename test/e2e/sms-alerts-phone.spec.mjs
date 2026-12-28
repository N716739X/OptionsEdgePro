import { expect, test } from '@playwright/test';

async function prepPage(page) {
  await page.addInitScript(() => {
    if (!localStorage.getItem('oe_token')) localStorage.setItem('oe_token', 'e2e-test-token');
    if (!localStorage.getItem('owp-tab')) localStorage.setItem('owp-tab', 'dashboard');
  });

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

  await page.route('**/*workers.dev/**', async (route) => {
    const url = route.request().url();
    if (url.includes('/auth/verify')) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ valid: true, status: 'active', tier: 'ia', email: 'e2e@test.com' }),
      });
    }
    if (url.includes('/api/alerts/sms') && route.request().method() === 'GET') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'not_configured',
          configured: false,
          enabled: false,
          twilioConfigured: false,
        }),
      });
    }
    await route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });
}

test('SMS phone input accepts typing with visible text color', async ({ page }) => {
  await prepPage(page);
  await page.goto('/', { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(400);
  const hidden = await page.evaluate(() =>
    document.getElementById('auth-overlay')?.classList.contains('hidden'),
  );
  if (!hidden) {
    await page.evaluate(() => document.getElementById('auth-overlay').classList.add('hidden'));
  }

  await page.locator('#alert-btn').click();
  await expect(page.locator('#alerts-panel')).toBeVisible();

  const phone = page.locator('#sms-alerts-phone');
  await phone.click();
  await phone.fill('5551234567');
  await expect(phone).toHaveValue('5551234567');

  const colors = await phone.evaluate((el) => {
    const cs = getComputedStyle(el);
    return { color: cs.color, backgroundColor: cs.backgroundColor };
  });
  expect(colors.color).not.toBe(colors.backgroundColor);
});