import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test } from 'vitest';
import { formatWindow } from '@/lib/time';
import { alert, alertDetails, E1, details, evidence as failed, EXPIRED, open, settings, shown, signedIn, type Handler } from './server';

const E2 = '00000000-0000-4000-8000-000000000002', E3 = '00000000-0000-4000-8000-000000000003';
const none = { body: { from: '', to: '', total: 0, items: [] } }, SETTINGS = { 'GET /detection-settings': { body: settings() }, 'GET /detection-settings/revisions': { body: { items: [settings()] } } };
const list = (items = [alert], nextCursor: string | null = null) => ({ body: { items, nextCursor, total: items.length ? 30 : 0, includesTestActivity: false } });
const asked = (calls: ReturnType<typeof signedIn>['calls']) => Object.fromEntries(calls.findLast(({ key }) => key === 'GET /alerts')!.url.searchParams);

test('alert filters work together, survive a reload and stay out of the address', async () => {
  const { calls } = signedIn({ ...SETTINGS, 'GET /alerts': list() }), first = open('/alerts?period=all');
  expect(await screen.findByText('30 alerts')).toBeInTheDocument();
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Severity' }), 'Medium');
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Honeypot' }), 'Cowrie laboratory');
  await userEvent.type(screen.getByLabelText('Source IP'), '192.0.2.10{Enter}');
  const all = { severity: 'medium', instanceId: 'cowrie-lab', sourceIp: '192.0.2.10', includeTestActivity: 'false', limit: '25' };
  await waitFor(() => { expect(asked(calls)).toEqual(all); });
  expect(shown.pathname + shown.search).toBe('/alerts?period=all&honeypot=cowrie-lab&severity=medium&with=sourceIp');
  const entry = shown;
  first.unmount(); calls.length = 0;
  const second = open(entry);
  await waitFor(() => { expect(asked(calls)).toEqual(all); });
  second.unmount();
  // A link opened in a new tab says what is missing.
  open('/alerts?with=sourceIp&severity=nonsense');
  expect(await screen.findByText(/Missing: source IP/)).toBeInTheDocument();
  expect(asked(calls)).not.toHaveProperty('severity');
});
test('alerts are paged, and a new filter starts again', async () => {
  const { calls } = signedIn({ ...SETTINGS, 'GET /alerts': ({ url }) => list([alert], url.searchParams.has('cursor') ? null : 'next') });
  open('/alerts');
  await userEvent.click(await screen.findByRole('button', { name: 'Next' }));
  expect(await screen.findByText('Page 2')).toBeInTheDocument();
  await waitFor(() => { expect(screen.getByRole('button', { name: 'Previous' })).toBeEnabled(); });
  await userEvent.click(screen.getByLabelText('Include test activity'));
  await waitFor(() => { expect(asked(calls)).toMatchObject({ includeTestActivity: 'true' }); });
  expect(asked(calls)).not.toHaveProperty('cursor');
});
test('without alerts the page says what would raise one, from the current settings', async () => {
  const { routes } = signedIn({ ...SETTINGS, 'GET /alerts': list([]), 'GET /detection-settings': { body: settings({ threshold: 8, windowSeconds: 300 }) } });
  const first = open('/alerts?period=all');
  expect(await screen.findByText(/fails to log in to one Cowrie honeypot 8 times within 300 seconds \(5 minutes\)/)).toBeInTheDocument();
  expect(screen.getByText('No alerts yet')).toBeInTheDocument();
  first.unmount();
  routes['GET /detection-settings'] = { body: settings({ enabled: false }) };
  open('/alerts');
  expect(await screen.findByText(/Detection is switched off/)).toBeInTheDocument();
});

test('an alert keeps facts and interpretation apart, and lists its evidence in order', async () => {
  const evidence = [failed({ eventId: E1, time: '2026-01-14T08:15:00.000001Z' }), failed({ eventId: E2, time: '2026-01-14T08:15:01.000000Z' }), failed({ eventId: E3, time: '2026-01-14T08:15:03.000000Z' })];
  signedIn({ ...SETTINGS, 'GET /alerts/b1': { body: alertDetails({ evidence, rule: { ...alertDetails().rule, threshold: 3, windowSeconds: 90 } }) }, 'GET /alerts/b1/correlations': none, [`GET /events/${E2}`]: { body: details({ eventId: E2 }) } });
  open('/alerts/b1');
  const card = async (name: string) => (await screen.findByRole('heading', { name })).parentElement!;
  const observed = await card('What was observed'), meaning = await card('What this may mean');
  expect(observed).toHaveTextContent('3 failed logins from one source IP on one honeypot within 90 seconds.');
  expect(observed).toHaveTextContent('192.0.2.10');
  expect(observed).not.toHaveTextContent(/attack|suspicious|guess|may warrant/i);
  expect(meaning).toHaveTextContent('This is an interpretation, not proof.');
  // The settings are those of the alert, not the current ones.
  const rule = await card('How the rule was met');
  expect(rule).toHaveTextContent('90 seconds');
  await waitFor(() => { expect(rule).toHaveTextContent('The rule now uses 5 failed logins within 60 seconds (1 minute).'); });
  const items = within(await card('Evidence events')).getAllByRole('row').slice(1);
  expect(items.map((item) => item.querySelector('time')!.dateTime)).toEqual(evidence.map(({ time }) => time));
  await userEvent.click(within(items[1]!).getByRole('button'));
  expect(await within(await screen.findByRole('dialog', { name: 'Event details' })).findByText('Recorded attributes')).toBeInTheDocument();
  expect(shown.pathname + shown.search).toBe(`/alerts/b1?event=${E2}`);
  expect(screen.queryByRole('button', { name: /block|respond|remediate|resolve|dismiss/i })).toBeNull();
});
test('related activity names other honeypots and is not called proof', async () => {
  const item = (publicationId: string, instanceId: string) => ({ publicationId, instanceId, time: '2026-01-14T08:20:00.000000Z', honeypotType: 'x', category: 'service interaction', protocol: 'http' });
  signedIn({ ...SETTINGS, 'GET /alerts/b1': { body: alertDetails() }, 'GET /alerts/b1/correlations': { body: { ...none.body, total: 1, items: [{ from: '2026-01-14T08:15:00.000000Z', to: '2026-01-14T08:20:00.000000Z', eventCount: 6, instances: [{ instanceId: 'cowrie-lab', honeypotType: 'cowrie' }, { instanceId: 'opencanary-lab', honeypotType: 'opencanary' }], evidence: [item(E1, 'cowrie-lab'), item(E2, 'opencanary-lab')], evidenceTruncated: false }] } } });
  open('/alerts/b1');
  expect(await screen.findByText('6 related events on Cowrie laboratory and OpenCanary laboratory')).toBeInTheDocument();
  expect(within(screen.getByRole('region', { name: 'Events on other honeypots' })).getAllByRole('button')).toHaveLength(1);
  expect(screen.getByText(/Related does not mean the same person or attacker/)).toBeInTheDocument();
});
test('an unknown alert and failed related activity are explained', async () => {
  signedIn({ ...SETTINGS, 'GET /alerts/b1': { body: alertDetails() }, 'GET /alerts/b1/correlations': { status: 422, body: { error: 'selection_too_large' } }, 'GET /alerts/bad': { status: 400, body: { error: 'invalid_request' } } });
  const first = open('/alerts/b1');
  expect(await screen.findByRole('alert')).toHaveTextContent('Too many events match.');
  first.unmount();
  open('/alerts/bad');
  expect(await screen.findByRole('heading', { name: 'Alert not found' })).toBeInTheDocument();
});
test('hostile text in evidence and related activity stays plain text', async () => {
  const HOSTILE = '<img src=x onerror="window.pwned=1"><a href="https://evil.example/">x</a>\u202E';
  signedIn({ ...SETTINGS, 'GET /alerts/b1': { body: alertDetails({ evidence: [failed({ username: HOSTILE, password: HOSTILE, message: HOSTILE, eventType: HOSTILE, service: HOSTILE })] }) }, 'GET /alerts/b1/correlations': { body: { ...none.body, total: 1, items: [{ from: '2026-01-14T08:15:00Z', to: '2026-01-14T08:20:00Z', eventCount: 2, instances: [], evidence: [{ publicationId: E2, time: '2026-01-14T08:20:00Z', instanceId: 'other', category: 'other', protocol: HOSTILE }], evidenceTruncated: false }] } } });
  const { baseElement } = open('/alerts/b1');
  await screen.findByRole('region', { name: 'Events on other honeypots' });
  expect(screen.getAllByText(/onerror=.*\\u\{202e\}/)).toHaveLength(4);
  expect(baseElement.querySelector('img, [onerror], a[href*="evil"]')).toBeNull();
});

const input = (name: string) => screen.getByRole('textbox', { name });
const enter = async (name: string, value: string) => { await userEvent.clear(input(name)); if (value) await userEvent.type(input(name), value); };
const review = () => userEvent.click(screen.getByRole('button', { name: 'Save rule' }));
async function form(put: Handler, more: Record<string, Handler> = {}) {
  const server = signedIn({ ...SETTINGS, ...more, 'PUT /detection-settings': put });
  open('/alerts/settings');
  await screen.findByRole('heading', { name: 'Repeated failed logins' });
  return { ...server, saved: () => server.calls.filter(({ key }) => key === 'PUT /detection-settings') };
}
test('invalid settings are explained and never sent', async () => {
  const { saved } = await form({ body: settings() });
  for (const value of ['', '1', '101', '5.5', '-5', '1e1', 'abc']) {
    await enter('Failed logins', value); await review();
    expect(screen.getByText('Enter a whole number from 2 to 100.')).toBeInTheDocument();
    expect(input('Failed logins')).toHaveAttribute('aria-invalid', 'true');
  }
  await enter('Failed logins', '5');
  for (const value of ['0', '86401']) { await enter('Within, in seconds', value); await review(); expect(screen.getByText('Enter a whole number from 1 to 86,400.')).toBeInTheDocument(); }
  await enter('Within, in seconds', '60'); await review();
  expect(screen.getByRole('alert')).toHaveTextContent('These values are already in use.');
  expect(screen.queryByRole('button', { name: 'Change rule' })).toBeNull();
  expect(saved()).toHaveLength(0);
});
test('settings are saved only after confirmation, with the revision that was reviewed and the CSRF token', async () => {
  const updated = settings({ revisionId: 'r2', threshold: 7 }), { saved, routes } = await form(() => { routes['GET /detection-settings'] = { body: updated }; routes['GET /detection-settings/revisions'] = { body: { items: [updated, settings()] } }; return { body: updated }; });
  await enter('Failed logins', '7'); await review();
  expect(screen.getByRole('heading', { name: 'Change the rule to 7 failed logins within 60 seconds?' })).toHaveFocus();
  expect(screen.getByText('5 failed logins, changes to')).toBeInTheDocument();
  expect(saved()).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Keep current rule' }));
  expect(saved()).toHaveLength(0);
  await review(); await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText('Saved. Events analysed from now on use these settings.')).toBeInTheDocument();
  expect(saved()).toHaveLength(1);
  expect(JSON.parse(saved()[0]!.body)).toEqual({ baseRevisionId: 'r1', enabled: true, threshold: 7, windowSeconds: 60 });
  expect(saved()[0]!.headers.get('X-CSRF-Token')).toBe('csrf-one');
  await waitFor(() => { expect(within(screen.getByRole('list', { name: 'Rule history' })).getAllByRole('listitem').map((row) => row.textContent?.includes('In use'))).toEqual([true, false]); });
});
test('a conflicting edit is not overwritten, and can be reviewed again', async () => {
  const theirs = settings({ revisionId: 'r9', threshold: 20 }), { saved, routes } = await form(({ body }) => JSON.parse(body).baseRevisionId === 'r9' ? { body: settings({ revisionId: 'r10', threshold: 7 }) } : { status: 409, body: { error: 'settings_changed' } });
  await enter('Failed logins', '7'); await review();
  routes['GET /detection-settings'] = { body: theirs };
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/^Not saved: the settings were changed by someone else/)).toBeInTheDocument();
  expect(input('Failed logins')).toHaveValue('7');
  expect(await screen.findByText(/after 20 failed logins within/)).toBeInTheDocument();
  await review();
  expect(screen.getByText('20 failed logins, changes to')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/^Saved\./)).toBeInTheDocument();
  expect(saved().map(({ body }) => JSON.parse(body).baseRevisionId)).toEqual(['r1', 'r9']);
});
test('saving with an expired session, a lost answer or a wrong token never claims success', async () => {
  const { routes } = await form({ unreachable: true });
  await enter('Failed logins', '7'); await review(); await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/it is not known whether the change was saved/)).toBeInTheDocument();
  routes['PUT /detection-settings'] = { status: 403, body: { error: 'invalid_csrf_token' } };
  await review(); await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/^Not saved\. Your sign-in has changed/)).toBeInTheDocument();
  routes['PUT /detection-settings'] = EXPIRED;
  await review(); await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText('Your session has ended. Sign in again to continue.')).toBeInTheDocument();
  expect(screen.queryByText('Detection rule')).toBeNull();
});
test('windows are shown in seconds with whole larger units', () => {
  expect([1, 45, 60, 90, 300, 3600, 86_400].map(formatWindow)).toEqual(['1 second', '45 seconds', '60 seconds (1 minute)', '90 seconds', '300 seconds (5 minutes)', '3,600 seconds (1 hour)', '86,400 seconds (24 hours)']);
});
