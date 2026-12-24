// Every page with a busy week, little data or no data: python infrastructure/phase75/verify_web.py --look=busy
import { expect, inspect, LAPTOP, PHONE, SHOTS, signIn, test } from './support';

const LOOK = process.env.HIA_TEST_LOOK!;
for (const [size, viewport] of [
  ['laptop', LAPTOP],
  ['phone', PHONE],
] as const)
  test(`${LOOK} data on a ${size}`, async ({ page }) => {
    test.setTimeout(150_000);
    await page.setViewportSize(viewport);
    const shot = async (name: string): Promise<void> => {
      const file = `${LOOK}-${name}-${size}`;
      await inspect(page, file);
      await page.screenshot({ path: `${SHOTS}/${file}-full.png`, fullPage: true });
    };
    await page.goto('/');
    await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
    if (LOOK === 'busy') await shot('sign-in');
    await signIn(page);
    await shot('overview');
    for (const [name, path] of Object.entries({
      events: '/events',
      timeline: '/events?view=timeline',
      alerts: '/alerts',
      rules: '/alerts/settings',
      rule: '/alerts/settings/repeated_failed_authentication',
      assurance: '/assurance',
      history: '/assurance/history',
      compare: '/assurance/compare',
      honeypots: '/honeypots',
      honeypot: '/honeypots/cowrie-lab',
      report: '/report',
      settings: '/settings',
    })) {
      await page.goto(path);
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      await shot(name);
    }
    await page.goto('/honeypots');
    await page.getByRole('button', { name: 'New honeypot' }).click();
    await shot('new-honeypot');
    await page.goto('/events');
    await page.getByRole('button', { name: 'Export CSV' }).click();
    await shot('export');
    if (LOOK === 'none') return;
    await page.goto('/events');
    await page
      .getByRole('button', { name: /^View details/ })
      .first()
      .click();
    await expect(
      page.getByRole('complementary', { name: 'Event details' }).getByText('Recorded attributes'),
    ).toBeVisible();
    await shot('event');
    if (LOOK !== 'busy') return;
    await page.goto('/alerts');
    await page.getByRole('list', { name: 'Alerts' }).getByRole('link').nth(1).click();
    await expect(page.getByRole('heading', { name: 'How the rule was met' })).toBeVisible();
    await shot('alert');
  });
