import AxeBuilder from '@axe-core/playwright';
import { expect, test as base, type Page } from '@playwright/test';

const USER = process.env.HIA_TEST_USER!, PASSWORD = process.env.HIA_TEST_PASSWORD!, SHOTS = process.env.HIA_SCREENSHOTS ?? 'test-results/screenshots';
const EXPECTED = JSON.parse(process.env.HIA_TEST_EXPECTED!) as { all: number; allWithTests: number; addresses: number; week: number; weekAddresses: number; address: number; combined: number; session: number; alerts: number } & Record<'instances' | 'eventTypes' | 'services', Record<string, number>>;
const NAMES: Record<string, string> = { 'cowrie-lab': 'Cowrie laboratory', 'opencanary-lab': 'OpenCanary laboratory' };
const LAPTOP = { width: 1366, height: 768 }, PHONE = { width: 390, height: 844 };

/** Every test also fails on a policy violation, a script error, a request to another host, or anything kept in browser storage. */
const test = base.extend<{ page: Page }>({ page: async ({ page, baseURL }, use) => {
  const problems: string[] = [];
  page.on('pageerror', (error) => problems.push(`error: ${error.message}`));
  page.on('console', (message) => { if (['error', 'warning'].includes(message.type()) && !/status of (401|404|500)/.test(message.text())) problems.push(message.text()); });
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
const figure = (page: Page, name: string): Promise<string | null> => page.getByRole('heading', { name, exact: true }).locator('xpath=../p[1]').textContent();
const total = async (page: Page, count: number): Promise<void> => { await expect(page.getByText(new RegExp(`^${count} events?$`))).toBeVisible(); };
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
  for (const dot of await page.locator('span[data-tone].size-2\\.5').all()) expect((await dot.boundingBox())!).toMatchObject({ width: 10, height: 10 });
  await inspect(page, `overview-${size}`);
  await page.screenshot({ path: `${SHOTS}/overview-${size}-full.png`, fullPage: true });
  for (const name of ['Honeypots', 'Events', 'Alerts', 'Assurance']) {
    if (size === 'phone') await page.getByRole('button', { name: 'Open menu' }).click();
    if (size === 'phone' && name === 'Honeypots') await inspect(page, 'menu-phone');
    await page.getByRole('navigation').getByRole('link', { name }).click();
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
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.1'); await page.getByRole('button', { name: 'Apply source IP' }).click();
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
  // One day is really zero, another has no record at all.
  await expect(page.getByText('Striped: not available.')).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/chart-tooltip.png` });
  await page.mouse.move(0, 0);
  await page.getByText('Show as table').click();
  const total = Number(await figure(page, 'Events'));
  const rows = await page.getByRole('region', { name: 'Events per period' }).locator('tbody td:last-child').allTextContents();
  expect(rows.filter((count) => count === '0')).toHaveLength(1);
  expect(rows.filter((count) => count === 'Not available')).toHaveLength(1);
  expect(rows.reduce((sum, count) => sum + (Number(count) || 0), 0)).toBe(total);
  await page.getByRole('combobox', { name: 'Period' }).selectOption('24h');
  await expect(page.getByText('Events per hour.')).toBeVisible();
  await page.getByRole('button', { name: 'UTC' }).click();
  await expect(page.locator('time').first()).toContainText('UTC');
  await inspect(page, 'overview-24h-utc');
  await page.getByRole('navigation').getByRole('link', { name: 'Events' }).click();
  const row = page.locator('tbody time').first(), first = await row.getAttribute('datetime');
  await page.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByText('Page 2')).toBeVisible();
  await expect(row).not.toHaveAttribute('datetime', first!);
  await page.getByRole('navigation').getByRole('link', { name: 'Assurance' }).click();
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
  await page.getByRole('navigation').getByRole('link', { name: 'Alerts' }).click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByText('1/3')).toHaveCount(0);
});

test('totals on every page match the database', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page);
  await expect(page.getByText('Unique source IPs')).toBeVisible();
  expect([await figure(page, 'Events'), await figure(page, 'Unique source IPs'), await figure(page, 'Alerts')]).toEqual([EXPECTED.week, EXPECTED.weekAddresses, EXPECTED.alerts].map(String));
  await page.getByRole('combobox', { name: 'Period' }).selectOption('all');
  await expect.poll(async () => [await figure(page, 'Events'), await figure(page, 'Unique source IPs')]).toEqual([EXPECTED.all, EXPECTED.addresses].map(String));
  for (const [title, values] of [['Events by honeypot', EXPECTED.instances], ['Events by type', EXPECTED.eventTypes], ['Events by service', EXPECTED.services]] as const) {
    const rows = await page.getByRole('heading', { name: title }).locator('xpath=..').getByRole('listitem').allTextContents();
    expect(rows.toSorted()).toEqual(Object.entries(values).map(([value, count]) => `${NAMES[value] ?? value}${count}`).toSorted());
    await page.getByRole('heading', { name: title }).locator('xpath=..').getByRole('link').first().click();
    const [value] = Object.entries(values).toSorted((a, b) => b[1] - a[1])[0]!;
    await total(page, values[value]!);
    expect(page.url()).toContain(title === 'Events by honeypot' ? 'honeypot=cowrie-lab' : 'with=');
    await page.goBack();
    await expect(page.getByRole('combobox', { name: 'Period' })).toHaveValue('all');
  }
  await page.getByLabel('Include test activity').click();
  await expect(page.getByText('Test activity is included.')).toBeVisible();
  await expect.poll(() => figure(page, 'Events')).toBe(String(EXPECTED.allWithTests));
  await inspect(page, 'overview-test-activity');
  await page.getByRole('link', { name: 'Events', exact: true }).last().click();
  await total(page, EXPECTED.allWithTests);
  await expect(page.getByText('Test', { exact: true })).toHaveCount(2);
});
test('filters work together and survive reload and Back, without captured values in the address', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/events?period=all');
  await total(page, EXPECTED.all);
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.1'); await page.keyboard.press('Enter');
  await total(page, EXPECTED.address);
  await page.getByRole('combobox', { name: 'Honeypot' }).selectOption('cowrie-lab');
  await page.getByRole('combobox', { name: 'Event type' }).selectOption('cowrie.login.failed');
  await page.getByRole('combobox', { name: 'Service' }).selectOption('ssh');
  await total(page, EXPECTED.combined);
  await inspect(page, 'events-all-filters');
  const kept = async (): Promise<void> => {
    await total(page, EXPECTED.combined);
    await expect(page.getByRole('textbox', { name: 'Source IP' })).toHaveValue('203.0.113.1');
    await expect(page.getByRole('combobox', { name: 'Event type' })).toHaveValue('cowrie.login.failed');
    expect(page.url()).not.toMatch(/203\.0|login|ssh/);
  };
  await kept(); await page.reload(); await kept();
  await page.getByRole('button', { name: 'Clear all' }).click();
  await total(page, EXPECTED.week);
  await page.goBack(); await kept();
  await page.goBack();
  await expect(page.getByRole('combobox', { name: 'Service' })).toHaveValue('');
});
test('timeline, related activity, raw event and time zones', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/events?period=all&view=timeline');
  await total(page, EXPECTED.all);
  await inspect(page, 'timeline-laptop');
  await page.getByRole('button', { name: 'Oldest first' }).click();
  await expect(page).toHaveURL(/order=oldest/);
  await expect(page.locator('main [aria-busy="false"]')).toBeVisible();
  const times = await page.locator('ol time').evaluateAll((all) => all.map((time) => time.getAttribute('datetime')!));
  expect(times).toHaveLength(25);
  expect(times).toEqual(times.toSorted());
  await page.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByText('Page 2')).toBeVisible();
  await expect(page.locator('ol time').first()).not.toHaveAttribute('datetime', times[0]!);
  await page.reload();
  await expect(page.getByText('Page 2')).toBeVisible();
  await page.goBack();
  await expect(page.locator('ol time').first()).toHaveAttribute('datetime', times[0]!);

  // The browser is in Cairo, two hours ahead of UTC in December and January.
  const first = page.locator('ol time').first(), local = (await first.textContent())!;
  await page.getByRole('button', { name: 'UTC' }).click();
  await expect(first).toHaveText(times[0]!.slice(11, 19));
  expect((Number(local.slice(0, 2)) - Number(times[0]!.slice(11, 13)) + 24) % 24).toBe(new Date(times[0]!).getMonth() > 9 || new Date(times[0]!).getMonth() < 3 ? 2 : 3);

  await page.goto('/events?period=all');
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.2'); await page.keyboard.press('Enter');
  await page.getByRole('button', { name: /^View details/ }).first().click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText('Values that look like passwords are masked.')).toBeVisible();
  await expect(dialog.getByText('synthetic-captured')).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Show raw event' }).scrollIntoViewIfNeeded();
  await inspect(page, 'raw-hidden');
  await dialog.getByRole('button', { name: 'Show raw event' }).click();
  await expect(dialog.getByText('synthetic-captured')).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Hide raw event' })).toBeFocused();
  await dialog.locator('pre').last().scrollIntoViewIfNeeded();
  await inspect(page, 'raw-shown');
  await dialog.getByRole('link', { name: 'Events in the same session' }).click();
  await total(page, EXPECTED.session);
  await expect(page.getByText(/does not prove that the same attacker/)).toBeVisible();
  expect(page.url()).not.toContain('sb1');
  await inspect(page, 'related-session');
  await page.getByRole('button', { name: 'Show that event' }).click();
  await dialog.getByRole('link', { name: 'Repeated failed authentication' }).click();
  await expect(page.getByRole('dialog', { name: 'Alert details' }).getByText('203.0.113.2')).toBeVisible();
});
test('custom range, empty result and an unreachable server', async ({ page }) => {
  await page.setViewportSize(PHONE);
  await signIn(page, '/events?view=timeline');
  await page.getByRole('combobox', { name: 'Period' }).selectOption('custom');
  await page.getByLabel(/^From/).fill('2020-01-01T00:00'); await page.getByLabel(/^To/).fill('2020-01-02T00:00');
  await page.getByRole('button', { name: 'Apply range' }).click();
  await expect(page.getByText('No events match')).toBeVisible();
  expect(new URL(page.url()).searchParams.get('from')).toBe('2019-12-31T22:00:00.000Z');
  await inspect(page, 'events-empty-custom-phone');
  await page.getByRole('button', { name: 'Clear all' }).click();
  await total(page, EXPECTED.week);
  await inspect(page, 'timeline-phone');
  await page.route('**/api/v1/events?**', (route) => route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"internal_error"}' }));
  await page.getByRole('button', { name: 'Oldest first' }).click();
  await expect(page.getByRole('alert')).toContainText('The server could not complete the request.');
  await inspect(page, 'events-error-phone');
});
