import AxeBuilder from '@axe-core/playwright';
import { expect, test as base, type Page } from '@playwright/test';

const USER = process.env.HIA_TEST_USER!, PASSWORD = process.env.HIA_TEST_PASSWORD!, SHOTS = process.env.HIA_SCREENSHOTS ?? 'test-results/screenshots';
const LAPTOP = { width: 1366, height: 768 }, PHONE = { width: 390, height: 844 };

/** Every test also fails on a policy violation, a script error, a request to another host, or anything kept in browser storage. */
const test = base.extend<{ page: Page }>({ page: async ({ page, baseURL }, use) => {
  const problems: string[] = [];
  page.on('pageerror', (error) => problems.push(`error: ${error.message}`));
  page.on('console', (message) => { if (['error', 'warning'].includes(message.type()) && !/status of (401|404)/.test(message.text())) problems.push(message.text()); });
  page.on('request', (request) => { if (new URL(request.url()).origin !== baseURL) problems.push(`request: ${request.url()}`); });
  await use(page);
  expect(problems).toEqual([]);
  if (page.url().startsWith(baseURL!)) expect(await page.evaluate(async () => [localStorage.length, sessionStorage.length, document.cookie, (await indexedDB.databases()).length, (await caches.keys()).length])).toEqual([0, 0, '', 0, 0]);
} });
async function signIn(page: Page, path = '/'): Promise<void> {
  await page.goto(path);
  await page.getByLabel('User name').fill(USER);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
}
const settled = async (page: Page): Promise<void> => { await expect(page.getByText('Loading', { exact: true })).toHaveCount(0); await page.waitForTimeout(300); };
async function inspect(page: Page, name: string): Promise<void> {
  await settled(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${name} scrolls sideways`).toBeLessThanOrEqual(0);
  await page.screenshot({ path: `${SHOTS}/${name}.png` });
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations.map(({ id, nodes }) => `${id}: ${nodes.map(({ target }) => target.join(' ')).join(', ')}`), name).toEqual([]);
}

test('signed out: only the sign-in page, usable with the keyboard', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await page.goto('/events');
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByRole('navigation')).toHaveCount(0);
  await inspect(page, 'sign-in-laptop');
  await expect(page.getByLabel('User name')).toBeFocused();
  await page.keyboard.type(USER); await page.keyboard.press('Tab'); await page.keyboard.type('wrong-password'); await page.keyboard.press('Enter');
  await expect(page.getByRole('alert')).toHaveText('The user name or password is not correct.');
  await inspect(page, 'sign-in-error');
  await page.keyboard.type(PASSWORD); await page.keyboard.press('Enter');
  // The address asked for is kept.
  await expect(page.getByRole('heading', { name: 'Events', level: 1 })).toBeFocused();
});
for (const [size, viewport] of [['laptop', LAPTOP], ['phone', PHONE]] as const) test(`every page on a ${size}`, async ({ page }) => {
  await page.setViewportSize(viewport);
  await signIn(page);
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.getByText('1/3')).toBeVisible();
  await inspect(page, `overview-${size}`);
  await page.screenshot({ path: `${SHOTS}/overview-${size}-full.png`, fullPage: true });
  for (const name of ['Honeypots', 'Events', 'Alerts', 'Assurance']) {
    if (size === 'phone') await page.getByRole('button', { name: 'Open menu' }).click();
    if (size === 'phone' && name === 'Honeypots') await inspect(page, 'menu-phone');
    await page.getByRole('link', { name, exact: true }).click();
    await expect(page.getByRole('heading', { name, level: 1 })).toBeFocused();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await inspect(page, `${name.toLowerCase()}-${size}`);
  }
  await page.goto('/honeypots/cowrie-lab');
  await expect(page.getByRole('heading', { name: 'Latest assessment' })).toBeVisible();
  await settled(page);
  await page.locator('summary').first().click();
  await inspect(page, `honeypot-${size}`);
  await page.screenshot({ path: `${SHOTS}/honeypot-${size}-full.png`, fullPage: true });
  await page.goto('/honeypots/opencanary-lab');
  await expect(page.getByText('Not assessed', { exact: true })).toBeVisible();
  await inspect(page, `honeypot-not-assessed-${size}`);
});
test('hostile content is plain text, and the panel returns the focus', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/events');
  await page.getByLabel('Source IP').fill('203.0.113.1'); await page.getByRole('button', { name: 'Apply' }).click();
  await expect(page.getByRole('row')).toHaveCount(7);
  const button = page.getByRole('button', { name: /^View details of the event/ }).nth(1);
  await button.focus(); await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Event details' });
  await expect(dialog.getByText('window.pwned=1').first()).toBeVisible();
  await expect(dialog.getByText('\\u{202e}').first()).toBeVisible();
  await inspect(page, 'event-details');
  expect(await page.evaluate(() => [document.querySelectorAll('img, iframe, a[href*="evil"], [onerror]').length, 'pwned' in window, document.title])).toEqual([0, false, 'Events - HIA Workbench']);
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(button).toBeFocused();
});
test('pages, filters, UTC, the chart and its table', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page);
  await settled(page);
  const bars = page.locator('.recharts-bar-rectangle path');
  await bars.last().hover();
  await expect(page.locator('.recharts-tooltip-wrapper').getByText(/\d+ events/)).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/chart-tooltip.png` });
  await page.mouse.move(0, 0);
  await page.getByText('Show as table').click();
  const total = Number(await page.getByRole('heading', { name: 'Events', exact: true }).locator('xpath=../p[1]').textContent());
  const rows = await page.getByRole('region', { name: 'Events per period' }).locator('tbody td:last-child').allTextContents();
  expect(rows.reduce((sum, count) => sum + Number(count), 0)).toBe(total);
  await page.getByRole('combobox', { name: 'Period' }).selectOption('24h');
  await expect(page.getByText('Events per hour.')).toBeVisible();
  await page.getByRole('button', { name: 'UTC' }).click();
  await expect(page.locator('time').first()).toContainText('UTC');
  await inspect(page, 'overview-24h-utc');
  await page.getByRole('link', { name: 'Events', exact: true }).click();
  const first = await page.locator('time').first().getAttribute('datetime');
  await page.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByText('Page 2')).toBeVisible();
  await expect(page.locator('time').first()).not.toHaveAttribute('datetime', first!);
  await page.getByRole('link', { name: 'Assurance' }).click();
  await page.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByRole('row')).toHaveCount(3);
});
test('visible focus and the skip link', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page);
  await page.goto('/honeypots');
  await settled(page);
  await page.evaluate(() => { (document.activeElement as HTMLElement).blur(); });
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab'); await page.keyboard.press('Tab');
  await page.screenshot({ path: `${SHOTS}/focus.png` });
  expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).toBe('solid');
  const skip = page.getByRole('link', { name: 'Skip to content' });
  await skip.focus();
  await expect(skip).toBeInViewport();
  await page.keyboard.press('Enter');
  await expect(page.locator('main')).toBeFocused();
});
test('session end, sign-out and the back button show no data', async ({ page, context }) => {
  await signIn(page);
  await expect(page.getByText('1/3')).toBeVisible();
  await context.clearCookies();
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible();
  await expect(page.getByText('1/3')).toHaveCount(0);
  await inspect(page, 'session-ended');
  await signIn(page);
  await page.getByRole('link', { name: 'Alerts', exact: true }).click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByText('1/3')).toHaveCount(0);
});
