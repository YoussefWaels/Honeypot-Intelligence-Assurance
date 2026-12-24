import AxeBuilder from '@axe-core/playwright';
import { expect, test as base, type Page } from '@playwright/test';

const USER = process.env.HIA_TEST_USER!,
  PASSWORD = process.env.HIA_TEST_PASSWORD!,
  SHOTS = process.env.HIA_SCREENSHOTS ?? 'test-results/screenshots';
export { expect, PASSWORD, SHOTS, USER };
export const LAPTOP = { width: 1366, height: 768 },
  PHONE = { width: 390, height: 844 };

/** Every test also fails on a policy violation, a script error, a request to another host, or anything kept in browser storage. */
export const test = base.extend<{ page: Page }>({
  page: async ({ page, baseURL }, use) => {
    const problems: string[] = [];
    page.on('pageerror', (error) => problems.push(`error: ${error.message}`));
    page.on('console', (message) => {
      if (['error', 'warning'].includes(message.type()) && !/status of (401|404|409|500)/.test(message.text()))
        problems.push(message.text());
    });
    page.on('request', (request) => {
      if (new URL(request.url()).origin !== baseURL) problems.push(`request: ${request.url()}`);
    });
    await use(page);
    expect(problems).toEqual([]);
    if (page.url().startsWith(baseURL!))
      expect(
        await page.evaluate(async () => [
          localStorage.length,
          sessionStorage.length,
          document.cookie,
          (await indexedDB.databases()).length,
          (await caches.keys()).length,
        ]),
      ).toEqual([0, 0, '', 0, 0]);
  },
});
export async function signIn(page: Page, path = '/'): Promise<void> {
  await page.goto(path);
  await page.getByLabel('User name').fill(USER);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
}
export const settled = async (page: Page): Promise<void> => {
  await expect(page.getByText('Loading', { exact: true })).toHaveCount(0);
  await page.waitForTimeout(300);
};
export const total = async (page: Page, count: number, unit = 'event'): Promise<void> => {
  await expect(page.getByText(new RegExp(`^${count} ${unit}s?$`))).toBeVisible();
};
export async function inspect(page: Page, name: string): Promise<void> {
  await settled(page);
  // One problem does not hide those of the pages after it.
  expect
    .soft(
      await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth),
      `${name} scrolls sideways`,
    )
    .toBeLessThanOrEqual(0);
  await page.screenshot({ path: `${SHOTS}/${name}.png` });
  const { violations } = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect
    .soft(
      violations.map(({ id, nodes }) => `${id}: ${nodes.map(({ target }) => target.join(' ')).join(', ')}`),
      name,
    )
    .toEqual([]);
}
