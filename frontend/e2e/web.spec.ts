import { readFileSync } from 'node:fs';
import type { Page } from '@playwright/test';
import { expect, inspect, LAPTOP, PASSWORD, PHONE, settled, SHOTS, signIn, test, total, USER } from './support';

const EXPECTED = JSON.parse(process.env.HIA_TEST_EXPECTED!) as {
  all: number;
  allWithTests: number;
  addresses: number;
  week: number;
  weekAddresses: number;
  weekLogins: number;
  address: number;
  combined: number;
  session: number;
  alerts: number;
} & Record<'instances' | 'eventTypes' | 'services', Record<string, number>>;
const NAMES: Record<string, string> = { 'cowrie-lab': 'Cowrie laboratory', 'opencanary-lab': 'OpenCanary laboratory' };

const figure = (page: Page, name: string): Promise<string | null> =>
  page
    .getByRole('region', { name: 'In numbers' })
    .getByRole('heading', { name, exact: true })
    .locator('xpath=..')
    .locator('p')
    .first()
    .textContent();
const nav = (page: Page, name: string) =>
  page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: new RegExp(`^${name}`) });
const details = (page: Page) => page.getByRole('complementary', { name: 'Event details' });
const loaded = async (page: Page): Promise<void> => {
  await expect(page.getByRole('region', { name: 'In numbers' })).toBeVisible();
};

test('signed out: only the sign-in page, usable with the keyboard', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await page.goto('/events');
  await expect(page.getByRole('heading', { name: 'Sign in to your honeypots' })).toBeVisible();
  await expect(page.getByRole('navigation')).toHaveCount(0);
  await inspect(page, 'sign-in-laptop');
  await expect(page.getByLabel('User name')).toBeFocused();
  await page.keyboard.type(USER);
  await page.keyboard.press('Tab');
  await page.keyboard.type('wrong-password');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('alert')).toHaveText('The user name or password is not correct.');
  await inspect(page, 'sign-in-error');
  await page.keyboard.type(PASSWORD);
  await page.keyboard.press('Enter');
  // The address asked for is kept.
  await expect(page.getByRole('heading', { name: 'Events', level: 1 })).toBeFocused();
});
for (const [size, viewport] of [
  ['laptop', LAPTOP],
  ['phone', PHONE],
] as const)
  test(`every page on a ${size}`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await signIn(page);
    await loaded(page);
    // Two of three were assessed, so the page must not say that all is well.
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('4 alerts this week');
    await expect(page.getByText(/OpenCanary laboratory has not been assessed\./)).toBeVisible();
    await expect(page.getByText(/passed every check/)).toHaveCount(0);
    await inspect(page, `overview-${size}`);
    await page.screenshot({ path: `${SHOTS}/overview-${size}-full.png`, fullPage: true });
    for (const name of ['Honeypots', 'Events', 'Alerts', 'Assurance', 'Report', 'Settings']) {
      await nav(page, name).click();
      await expect(page.getByRole('heading', { level: 1 })).toBeFocused();
      await expect(page).toHaveTitle(`${name} - HIA Workbench`);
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
    await expect(page.getByText('No completed assessment', { exact: true })).toBeVisible();
    await inspect(page, `honeypot-not-assessed-${size}`);
  });
test('hostile content is plain text, and the panel returns the focus', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/events');
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.1');
  await page.getByRole('button', { name: 'Apply source IP' }).click();
  await expect(page.getByRole('row')).toHaveCount(7);
  const button = page.getByRole('button', { name: /^View details of the event/ }).nth(1);
  await button.focus();
  await page.keyboard.press('Enter');
  const dialog = details(page);
  await expect(dialog.getByText('window.pwned=1').first()).toBeVisible();
  await expect(dialog.getByText('\\u{202e}').first()).toBeVisible();
  await inspect(page, 'event-details');
  expect(
    await page.evaluate(() => [
      document.querySelectorAll('img, iframe, a[href*="evil"], [onerror]').length,
      'pwned' in window,
      document.title,
    ]),
  ).toEqual([0, false, 'Events - HIA Workbench']);
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(button).toBeFocused();
});
test('an export has exactly the matching events, masked and safe for a spreadsheet', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/events?period=all');
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.1');
  await page.keyboard.press('Enter');
  await total(page, EXPECTED.address);
  await page.getByRole('button', { name: 'Export CSV' }).click();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download CSV' }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^hia-events-\d{8}T\d{6}Z\.csv$/);
  const text = readFileSync(await download.path(), 'utf8');
  expect(text.trimEnd().split('\r\n')).toHaveLength(EXPECTED.address + 1);
  expect(text).not.toContain('synthetic-captured');
  expect(text).not.toContain('\u202E');
  await expect(page.getByText(/The file was created/)).toBeVisible();
  await inspect(page, 'export-done');
});
test('the report is printed without the page around it', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/report');
  const paper = page.getByRole('article', { name: 'Honeypot activity report' });
  await expect(paper.getByText('Limits of this report')).toBeVisible();
  await expect(paper.locator('dl').nth(1)).toContainText(String(EXPECTED.week));
  await page.emulateMedia({ media: 'print' });
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeHidden();
  await expect(page.getByRole('button')).toHaveCount(0);
  await expect(paper).toBeVisible();
  await page.pdf({ path: `${SHOTS}/report.pdf`, preferCSSPageSize: true });
});
test('pages, filters, UTC, the chart and its table', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page);
  await settled(page);
  const bars = page.locator('.recharts-bar-rectangle path');
  await bars.last().hover();
  await expect(page.locator('.recharts-tooltip-wrapper').getByText(/\d/).first()).toBeVisible();
  // One day is really zero, another has no record at all.
  await expect(page.getByText('Not available', { exact: true }).first()).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/chart-tooltip.png` });
  await page.mouse.move(0, 0);
  await page.getByText('Show as table').click();
  const total = Number(await figure(page, 'Events'));
  // One column for each honeypot, added up for the day.
  const rows = await page
    .getByRole('region', { name: 'Events per period' })
    .locator('tbody tr')
    .evaluateAll((all) =>
      all.map((row) => {
        const cells = [...row.querySelectorAll('td')].slice(1).map((cell) => cell.textContent ?? '');
        return cells.includes('Not available')
          ? [...new Set(cells)].join()
          : String(cells.reduce((sum, cell) => sum + Number(cell.replaceAll(',', '')), 0));
      }),
    );
  expect(rows.filter((count) => count === '0')).toHaveLength(1);
  expect(rows.filter((count) => count === 'Not available')).toHaveLength(1);
  expect(rows.reduce((sum, count) => sum + (Number(count) || 0), 0)).toBe(total);
  await page.getByRole('button', { name: '24 hours' }).click();
  await expect(page).toHaveURL(/period=24h/);
  await page.getByRole('button', { name: 'UTC' }).click();
  await expect(page.getByText(/^Updated .* UTC$/)).toBeVisible();
  await inspect(page, 'overview-24h-utc');
  await nav(page, 'Events').click();
  const row = page.locator('tbody time').first(),
    first = await row.getAttribute('datetime');
  await page.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByText('Page 2')).toBeVisible();
  await expect(row).not.toHaveAttribute('datetime', first!);
  await nav(page, 'Assurance').click();
  await page.getByRole('link', { name: 'History of Cowrie laboratory' }).click();
  await page.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByRole('list', { name: 'Assessments of Cowrie laboratory' }).getByRole('listitem')).toHaveCount(
    2,
  );
});
test('visible focus and the skip link', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page);
  await page.goto('/honeypots');
  await settled(page);
  await page.evaluate(() => {
    (document.activeElement as HTMLElement).blur();
  });
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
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
  await loaded(page);
  await context.clearCookies();
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible();
  await expect(page.getByRole('region', { name: 'In numbers' })).toHaveCount(0);
  await inspect(page, 'session-ended');
  await signIn(page);
  await nav(page, 'Alerts').click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to your honeypots' })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Sign in to your honeypots' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'In numbers' })).toHaveCount(0);
});

test('totals on every page match the database', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page);
  await loaded(page);
  expect([
    await figure(page, 'Events'),
    await figure(page, 'Source IPs'),
    await figure(page, 'Failed logins'),
    await figure(page, 'Alerts'),
  ]).toEqual([EXPECTED.week, EXPECTED.weekAddresses, EXPECTED.weekLogins, EXPECTED.alerts].map(String));
  await page.getByRole('button', { name: 'All time' }).click();
  await expect
    .poll(async () => [await figure(page, 'Events'), await figure(page, 'Source IPs')])
    .toEqual([EXPECTED.all, EXPECTED.addresses].map(String));
  // The lists show a plain name for each value and link to exactly these events.
  const names: Array<[string, Record<string, number>, Record<string, string>]> = [
    ['Events by honeypot', EXPECTED.instances, NAMES],
    [
      'What they did',
      EXPECTED.eventTypes,
      { 'cowrie.login.failed': 'Login failed', 'cowrie.command.input': 'Command run', 3000: 'Page requested' },
    ],
    ['By service', EXPECTED.services, { ssh: 'SSH', http: 'HTTP' }],
  ];
  for (const [title, values, known] of names) {
    const [value, count] = Object.entries(values).toSorted((one, two) => two[1] - one[1])[0]!,
      box = page.getByRole('heading', { name: title, exact: true }).locator('xpath=..');
    for (const [each, number] of Object.entries(values))
      if (each !== 'null')
        await expect(
          box
            .getByRole('listitem')
            .filter({ hasText: known[each] ?? each })
            .first(),
        ).toContainText(String(number));
    await box
      .getByRole('link', { name: known[value] ?? value })
      .first()
      .click();
    await total(page, count);
    expect(page.url()).toContain(title === 'Events by honeypot' ? 'honeypot=cowrie-lab' : 'with=');
    await page.goBack();
    await expect(page.getByRole('button', { name: 'All time' })).toHaveAttribute('aria-pressed', 'true');
  }
  await page.getByLabel('Include test activity').click();
  await expect(page.getByText('Test activity is included.')).toBeVisible();
  await expect.poll(() => figure(page, 'Events')).toBe(String(EXPECTED.allWithTests));
  await inspect(page, 'overview-test-activity');
  await page.getByRole('link', { name: /events, show them$/ }).click();
  await total(page, EXPECTED.allWithTests);
  await expect(page.getByText('Test', { exact: true })).toHaveCount(2);
});
test('filters work together and survive reload and Back, without captured values in the address', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/events?period=all');
  await total(page, EXPECTED.all);
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.1');
  await page.keyboard.press('Enter');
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
  await kept();
  await page.reload();
  await kept();
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await total(page, EXPECTED.week);
  await page.goBack();
  await kept();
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
  const first = page.locator('ol time').first(),
    local = (await first.textContent())!;
  await page.getByRole('button', { name: 'UTC' }).click();
  await expect(first).toHaveText(times[0]!.slice(11, 19));
  expect((Number(local.slice(0, 2)) - Number(times[0]!.slice(11, 13)) + 24) % 24).toBe(
    new Date(times[0]!).getMonth() > 9 || new Date(times[0]!).getMonth() < 3 ? 2 : 3,
  );

  await page.goto('/events?period=all');
  await page.getByRole('textbox', { name: 'Source IP' }).fill('203.0.113.2');
  await page.keyboard.press('Enter');
  await total(page, 5);
  await page
    .getByRole('button', { name: /^View details/ })
    .first()
    .click();
  const dialog = details(page);
  await expect(dialog.getByText('Values that look like passwords are masked.')).toBeVisible();
  await expect(dialog.getByText('synthetic-captured')).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Show original record' }).scrollIntoViewIfNeeded();
  await inspect(page, 'raw-hidden');
  await dialog.getByRole('button', { name: 'Show original record' }).click();
  await expect(dialog.getByText('synthetic-captured')).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Hide original record' })).toBeFocused();
  await dialog.locator('pre').last().scrollIntoViewIfNeeded();
  await inspect(page, 'raw-shown');
  await dialog.getByRole('link', { name: 'Same session' }).click();
  await total(page, EXPECTED.session);
  await expect(page.getByText(/does not prove that the same attacker/)).toBeVisible();
  expect(page.url()).not.toContain('sb1');
  await inspect(page, 'related-session');
  await page.getByRole('button', { name: 'Show that event' }).click();
  await dialog.getByRole('link', { name: 'Repeated failed authentication' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/^203\.0\.113\.2 failed to log in 5 times/);
});
test('custom range, empty result and an unreachable server', async ({ page }) => {
  await page.setViewportSize(PHONE);
  await signIn(page, '/events?view=timeline');
  await page.getByRole('combobox', { name: 'Period' }).selectOption('custom');
  await page.getByLabel(/^From/).fill('2020-01-01T00:00');
  await page.getByLabel(/^To/).fill('2020-01-02T00:00');
  await page.getByRole('button', { name: 'Apply range' }).click();
  await expect(page.getByText('No events match')).toBeVisible();
  expect(new URL(page.url()).searchParams.get('from')).toBe('2019-12-31T22:00:00.000Z');
  await inspect(page, 'events-empty-custom-phone');
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await total(page, EXPECTED.week);
  await inspect(page, 'timeline-phone');
  await page.route('**/api/v1/events?**', (route) =>
    route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"internal_error"}' }),
  );
  await page.getByRole('button', { name: 'Oldest first' }).click();
  await expect(page.getByRole('alert')).toContainText('The server could not complete the request.');
  await inspect(page, 'events-error-phone');
});
