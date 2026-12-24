// Runs after web.spec.ts, because it adds events and changes the settings of the isolated database.
import { execFileSync } from 'node:child_process';
import type { Page } from '@playwright/test';
import { expect, inspect, LAPTOP, PHONE, settled, SHOTS, signIn, test, total } from './support';

const COMMAND = 'python infrastructure/assurance/assess.py --watch';
const lab = (...action: string[]): void => {
  execFileSync('docker', ['exec', process.env.HIA_TEST_LAB!, 'node', '/lab.mjs', ...action], {
    env: { ...process.env, MSYS_NO_PATHCONV: '1' },
  });
};
const card = (page: Page, name: string) =>
  page
    .locator('main section')
    .filter({ has: page.getByRole('heading', { name, exact: true }) })
    .first();
const full = async (page: Page, name: string): Promise<void> => {
  await inspect(page, name);
  await page.screenshot({ path: `${SHOTS}/${name}-full.png`, fullPage: true });
};
const search = async (page: Page, ip: string): Promise<void> => {
  await page.getByRole('textbox', { name: 'Source IP' }).fill(ip);
  await page.keyboard.press('Enter');
};

test('failed logins raise an alert that appears with its evidence', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/alerts?period=all');
  await total(page, 4, 'alert');
  await search(page, '198.51.100.77');
  await expect(
    page.getByText(/An alert is raised when the activity of one source IP meets a rule. All 30 rules are switched on./),
  ).toBeVisible();
  await inspect(page, 'alerts-empty');
  lab('attack', '198.51.100.77', '4');
  await page.getByRole('button', { name: 'Refresh' }).click();
  await settled(page);
  await expect(page.getByText('No alerts match')).toBeVisible();
  lab('attack', '198.51.100.77', '1');
  await page.getByRole('button', { name: 'Refresh' }).click();
  await total(page, 1, 'alert');
  await page.getByRole('combobox', { name: 'Severity' }).selectOption('medium');
  await page.getByRole('combobox', { name: 'Honeypot' }).selectOption('cowrie-lab');
  await total(page, 1, 'alert');
  await page.getByRole('link', { name: 'Repeated failed authentication' }).first().click();
  await expect(card(page, 'What was observed')).toContainText(
    '5 failed logins from one source IP on one honeypot within 60 seconds (1 minute).',
  );
  await expect(card(page, 'What was observed')).toContainText('198.51.100.77');
  await expect(card(page, 'What this may mean')).toContainText('This is an interpretation, not proof.');
  const evidence = card(page, 'Evidence events').locator('tbody tr');
  await expect(evidence).toHaveCount(5);
  const times = await evidence.locator('time').evaluateAll((all) => all.map((time) => time.getAttribute('datetime')!));
  expect(times).toEqual(times.toSorted());
  await expect(
    card(page, 'Other honeypots at the same time').getByText(/7 related events on .*OpenCanary laboratory/),
  ).toBeVisible();
  await full(page, 'alert-laptop');
  await page.setViewportSize(PHONE);
  await full(page, 'alert-phone');
  await page.setViewportSize(LAPTOP);
  await evidence.first().getByRole('button').click();
  const dialog = page.getByRole('dialog', { name: 'Event details' });
  await expect(dialog.getByText('Values that look like passwords are masked.')).toBeVisible();
  expect(await page.evaluate(() => document.querySelectorAll('main b, dialog b').length)).toBe(0);
  await page.keyboard.press('Escape');
  await expect(evidence.first().getByRole('button')).toBeFocused();
  const kept = async (): Promise<void> => {
    await total(page, 1, 'alert');
    await expect(page.getByRole('textbox', { name: 'Source IP' })).toHaveValue('198.51.100.77');
    await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('medium');
    expect(page.url()).not.toContain('198.51');
  };
  await page.goBack();
  await kept();
  await page.reload();
  await kept();
});
test('settings are confirmed, protected from conflicting edits and used by detection', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/alerts');
  await page.getByRole('navigation', { name: 'Alert pages' }).getByRole('link', { name: 'Detection rules' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Detection rules' })).toBeVisible();
  await page.getByRole('link', { name: 'Repeated failed authentication', exact: true }).click();
  await page.getByRole('textbox', { name: 'Failed logins' }).fill('1');
  await page.getByRole('button', { name: 'Save rule' }).click();
  await expect(page.getByText('Enter a whole number from 2 to 100.')).toBeVisible();
  await inspect(page, 'settings-invalid');
  await page.getByRole('textbox', { name: 'Failed logins' }).fill('3');
  await page.getByRole('textbox', { name: 'Within, in seconds' }).fill('120');
  await page.getByRole('button', { name: 'Save rule' }).click();
  await full(page, 'settings-confirm');
  lab('settings', '9', '60');
  await page.getByRole('button', { name: 'Change rule' }).click();
  await expect(page.getByText(/^Not saved: the settings were changed by someone else/)).toBeVisible();
  await expect(page.getByText(/an alert is raised by 9 failed logins/)).toBeVisible();
  await inspect(page, 'settings-conflict');
  await page.getByRole('button', { name: 'Save rule' }).click();
  await page.getByRole('button', { name: 'Change rule' }).click();
  await expect(page.getByText('Saved. Events analysed from now on use these settings.')).toBeVisible();
  await expect(page.getByRole('list', { name: 'Rule history' }).getByRole('listitem')).toHaveCount(3);
  await page.setViewportSize(PHONE);
  await full(page, 'settings-phone');
  await page.setViewportSize(LAPTOP);
  lab('attack', '198.51.100.88', '3');
  await page.goto('/alerts');
  await search(page, '198.51.100.88');
  await total(page, 1, 'alert');
  await page.getByRole('link', { name: 'Repeated failed authentication' }).first().click();
  await expect(card(page, 'How the rule was met')).toContainText('120 seconds (2 minutes)');
  // An earlier alert keeps the settings it was raised with.
  await page.goto('/alerts?period=all');
  await search(page, '198.51.100.77');
  await total(page, 1, 'alert');
  await page.getByRole('link', { name: 'Repeated failed authentication' }).first().click();
  await expect(card(page, 'How the rule was met')).toContainText(
    'The rule now uses 3 failed logins within 120 seconds',
  );
  await expect(card(page, 'Evidence events').locator('tbody tr')).toHaveCount(5);
});
test('rules can be switched off one by one, and alerts can be filtered by rule', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/alerts/settings');
  await expect(page.getByRole('switch')).toHaveCount(30);
  await full(page, 'rules-laptop');
  await page.setViewportSize(PHONE);
  await full(page, 'rules-phone');
  await page.setViewportSize(LAPTOP);
  await page.getByRole('switch', { name: 'Login accepted', exact: true }).click();
  await expect(page.getByText(/^Login accepted is now switched off\./)).toBeVisible();
  await page.reload();
  await expect(page.getByRole('switch', { name: 'Login accepted', exact: true })).toHaveAttribute(
    'aria-checked',
    'false',
  );
  await expect(page.getByText('29 of 30 rules are switched on.')).toBeVisible();
  lab('intrusion', '198.51.100.99');
  await page.goto('/alerts');
  await search(page, '198.51.100.99');
  await total(page, 3, 'alert');
  // The test before this one made three failed logins enough for the first rule.
  await expect(page.getByRole('list', { name: 'Alerts' }).getByRole('link')).toHaveText([
    'Download command',
    'Login accepted after failures',
    'Repeated failed authentication',
  ]);
  await page.getByRole('combobox', { name: 'Rule' }).selectOption({ label: 'Download command' });
  await total(page, 1, 'alert');
  await page.getByRole('link', { name: 'Download command' }).click();
  await expect(card(page, 'Evidence events').getByText('CMD: wget http://192.0.2.1/<b>x</b>')).toBeVisible();
  await full(page, 'alert-command');
  await page.goBack();
  await page.getByRole('combobox', { name: 'Rule' }).selectOption({ label: 'Login accepted after failures' });
  await page.getByRole('link', { name: 'Login accepted after failures' }).click();
  await expect(card(page, 'Evidence events').locator('tbody tr')).toHaveCount(4);
  await full(page, 'alert-sequence');
});
test('an assessment goes from request to report, and can fail to', async ({ page }) => {
  test.setTimeout(90_000);
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/assurance?honeypot=opencanary-lab');
  const start = page.getByRole('button', { name: 'Request assessment of OpenCanary laboratory' });
  await expect(page.getByText('No completed assessment')).toBeVisible();
  await start.click();
  await expect(page.getByText('Waiting for the assessment runner on this computer')).toBeVisible();
  await expect(page.getByText(COMMAND)).toBeVisible();
  await page.waitForTimeout(6000);
  await expect(page.getByText('Assessment is running')).toHaveCount(0);
  await inspect(page, 'assessment-pending');
  await page.setViewportSize(PHONE);
  await inspect(page, 'assessment-pending-phone');
  await page.setViewportSize(LAPTOP);
  await page.reload();
  await expect(page.getByText('Waiting for the assessment runner on this computer')).toBeVisible();
  lab('claim');
  await expect(page.getByText('Assessment is running')).toBeVisible({ timeout: 8000 });
  await expect(page.getByText(COMMAND)).toHaveCount(0);
  await inspect(page, 'assessment-running');
  lab('finish');
  await expect(page.getByText('Assessment finished')).toBeVisible({ timeout: 8000 });
  const row = (name: string) => page.getByRole('button', { name: new RegExp(`^${name}`) });
  await expect(row('Message broker')).toContainText('Not assessed');
  // The failed check is open from the start.
  await expect(row('Resource limits')).toHaveAttribute('aria-expanded', 'true');
  await expect(page.getByText('Set a memory limit.')).toBeVisible();
  await full(page, 'assessment-completed');
  await start.click();
  await expect(page.getByText('Waiting for the assessment runner on this computer')).toBeVisible();
  lab('claim');
  lab('interrupt');
  await expect(page.getByText('Assessment was interrupted')).toBeVisible({ timeout: 8000 });
  await inspect(page, 'assessment-interrupted');
  await start.click();
  await expect(page.getByText('Waiting for the assessment runner on this computer')).toBeVisible();
  lab('expire');
  await expect(page.getByText('Request expired')).toBeVisible({ timeout: 8000 });
  await inspect(page, 'assessment-expired');
  await page.getByRole('link', { name: 'Full report of OpenCanary laboratory' }).click();
  await expect(page.getByRole('heading', { name: 'Assessment report' })).toBeFocused();
  await full(page, 'report-laptop');
});
test('history and comparison', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/assurance');
  await page.getByRole('link', { name: 'Compare with previous assessment of Cowrie laboratory' }).click();
  await expect(page.getByRole('heading', { name: 'No check changed on Cowrie laboratory' })).toBeVisible();
  await page.goto('/assurance/history/cowrie-lab');
  await inspect(page, 'history-laptop');
  // The assessment with the failed check, against the one before it.
  await page
    .getByRole('listitem')
    .filter({ hasText: /Needs fixing|Partly assessed/ })
    .first()
    .getByRole('link', { name: /^Compare/ })
    .click();
  await expect(page.getByRole('heading', { name: '1 of 15 checks changed on Cowrie laboratory' })).toBeVisible();
  await expect(page.locator('li[data-changed]')).toHaveCount(15);
  await expect(page.locator('li[data-changed]').first()).toHaveAttribute('data-changed', 'true');
  await full(page, 'comparison-laptop');
  await page.setViewportSize(PHONE);
  await full(page, 'comparison-phone');
  await page.goBack();
  await expect(page.getByRole('heading', { name: 'Assessment history' })).toBeVisible();
  await inspect(page, 'history-phone');
  await expect(page.getByRole('button', { name: /block|respond|remediate/i })).toHaveCount(0);
});
test('a honeypot is stopped, started, created and removed on the website', async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize(LAPTOP);
  await signIn(page, '/honeypots');
  const cowrie = card(page, 'Cowrie laboratory'),
    waiting = 'Waiting for the runner on this computer',
    soon = { timeout: 8000 };
  await cowrie.getByRole('button', { name: 'Stop Cowrie laboratory' }).click();
  await expect(cowrie.getByRole('heading', { name: 'Stop Cowrie laboratory?' })).toBeFocused();
  await full(page, 'honeypot-stop');
  await cowrie.getByRole('button', { name: 'Stop honeypot' }).click();
  await expect(cowrie.getByText(waiting)).toBeVisible();
  await full(page, 'honeypot-waiting');
  lab('take');
  await expect(cowrie.getByText('Stopping', { exact: true })).toBeVisible(soon);
  lab('report');
  await expect(cowrie.getByText('It records nothing until it is started again.')).toBeVisible(soon);
  await expect(cowrie.getByRole('button', { name: 'Stop Cowrie laboratory' })).toHaveCount(0);
  await full(page, 'honeypot-stopped');
  await page.goto('/');
  // Newer alerts come first in the list beside it.
  await expect(card(page, 'Can you trust the honeypots?').getByText('Stopped', { exact: true })).toBeVisible();
  await page.goto('/honeypots');
  await cowrie.getByRole('button', { name: 'Start Cowrie laboratory' }).click();
  await expect(cowrie.getByText(waiting)).toBeVisible();
  lab('take');
  lab('report', 'not_ready');
  await expect(cowrie.getByText('Could not be started')).toBeVisible(soon);
  await inspect(page, 'honeypot-failed');
  await cowrie.getByRole('button', { name: 'Start Cowrie laboratory' }).click();
  await expect(cowrie.getByText(waiting)).toBeVisible();
  lab('take');
  lab('report');
  await expect(cowrie.getByRole('button', { name: 'Stop Cowrie laboratory' })).toBeVisible(soon);

  await page.getByRole('button', { name: 'New honeypot' }).click();
  await page.getByRole('button', { name: 'Create honeypot' }).click();
  await expect(page.getByText('Choose a template.')).toBeVisible();
  await full(page, 'honeypot-new');
  await page.setViewportSize(PHONE);
  await full(page, 'honeypot-new-phone');
  await page.setViewportSize(LAPTOP);
  await page.getByRole('radio', { name: /^File server/ }).check();
  await page.getByRole('textbox', { name: 'Name' }).fill('OpenCanary laboratory');
  await page.getByRole('button', { name: 'Create honeypot' }).click();
  await expect(page.getByText('Another honeypot already has this name.')).toBeVisible();
  await page.getByRole('textbox', { name: 'Name' }).fill('Shared files');
  await page.getByRole('button', { name: 'Create honeypot' }).click();
  const files = card(page, 'Shared files');
  await expect(files.getByText(waiting)).toBeVisible();
  lab('take');
  lab('report');
  await expect(
    files
      .getByRole('button', { name: 'Remove Shared files' })
      .or(page.getByRole('button', { name: 'Remove Shared files' })),
  ).toBeVisible(soon);
  await expect(page.getByText('Pretends to be a file server')).toBeVisible();
  await full(page, 'honeypot-created');
  await page.getByRole('button', { name: 'Remove Shared files' }).click();
  await expect(page.getByRole('region', { name: 'Remove Shared files?' })).toContainText('This cannot be undone.');
  await page.getByRole('button', { name: 'Remove honeypot' }).click();
  await expect(page.getByText(waiting)).toBeVisible();
  lab('take');
  lab('report');
  await expect(page.getByRole('list', { name: 'Removed honeypots' }).getByText('Shared files')).toBeVisible(soon);
  await expect(page.getByRole('button', { name: 'Remove Shared files' })).toHaveCount(0);
  await full(page, 'honeypot-removed');
});
test('old events are deleted only after a confirmation, and those of alerts stay', async ({ page }) => {
  await page.setViewportSize(LAPTOP);
  lab('old', '12', '40');
  lab('old', '3', '100');
  await signIn(page, '/settings');
  await expect(page.getByRole('radio', { name: /^30 days.*15 events/ })).toBeVisible();
  await expect(page.getByRole('radio', { name: /^90 days.*3 events/ })).toBeVisible();
  await expect(page.getByRole('radio', { name: /^Forever/ })).toBeChecked();
  await full(page, 'retention');
  await page.getByRole('radio', { name: /^90 days/ }).check();
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('heading', { name: 'Delete events older than 90 days?' })).toBeFocused();
  await full(page, 'retention-confirm');
  await page.setViewportSize(PHONE);
  await full(page, 'retention-phone');
  await page.setViewportSize(LAPTOP);
  await page.getByRole('button', { name: 'Delete old events' }).click();
  await expect(page.getByText(/^Saved\. Events older than 90 days/)).toBeVisible();
  lab('clear');
  await page.reload();
  await expect(page.getByText(/^3 events deleted/)).toBeVisible();
  await expect(page.getByRole('radio', { name: /^90 days.*nothing/ })).toBeChecked();
  await expect(page.getByRole('radio', { name: /^30 days.*12 events/ })).toBeVisible();
  await page.goto('/alerts?period=all');
  await page.getByRole('list', { name: 'Alerts' }).getByRole('link').first().click();
  await expect(card(page, 'Evidence events').locator('tbody tr').first()).toBeVisible();
});
