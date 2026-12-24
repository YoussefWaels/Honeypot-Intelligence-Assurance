import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { activity, details, E1, event, events, EXPIRED, open, session, shown, signedIn, type Handler } from './server';

const EXPORT = 'POST /events/export',
  saved: Array<{ name: string; blob: Blob }> = [];
beforeEach(() => {
  let last: Blob;
  saved.length = 0;
  URL.createObjectURL = (blob) => {
    last = blob as Blob;
    return 'blob:test';
  };
  URL.revokeObjectURL = () => {};
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ name: this.download, blob: last });
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});
const page = (total: number, more: Record<string, Handler> = {}, over = {}) =>
  signedIn({
    'GET /events': { body: events(total ? [event()] : [], { total, ...over }) },
    [EXPORT]: { body: 'csv' },
    ...more,
  });
const panel = async () => {
  await userEvent.click(await screen.findByRole('button', { name: 'Export CSV' }));
  return within(await screen.findByRole('region', { name: 'Export CSV' }));
};

test('the export sends the filters of the list in the body, with the CSRF token', async () => {
  const { calls } = page(3);
  open('/events?period=all&honeypot=cowrie-lab');
  await userEvent.type(await screen.findByLabelText('Source IP'), '192.0.2.10{Enter}');
  await userEvent.click(screen.getByRole('button', { name: 'Oldest first' }));
  const view = await panel();
  expect(await view.findByRole('heading', { name: 'Export 3 events as CSV' })).toHaveFocus();
  expect(view.getByText('Passwords are masked')).toBeInTheDocument();
  expect(view.getByText('Safe to open in Excel')).toBeInTheDocument();
  expect(view.queryByText('Test activity is included.')).toBeNull();
  await userEvent.click(view.getByRole('button', { name: 'Download CSV' }));
  expect(await view.findByText(/The file was created/)).toBeInTheDocument();
  const [call] = calls.filter(({ key }) => key === EXPORT);
  expect(JSON.parse(call!.body)).toEqual({
    includeTestActivity: false,
    order: 'oldest',
    instanceId: ['cowrie-lab'],
    sourceIp: ['192.0.2.10'],
  });
  expect([...call!.url.searchParams]).toEqual([]);
  expect(call!.headers.get('X-CSRF-Token')).toBe('csrf-one');
  expect(saved).toHaveLength(1);
  expect(saved[0]!.name).toMatch(/^hia-events-\d{8}T\d{6}Z\.csv$/);
  expect(shown.search).not.toContain('192.0.2');
});
test.each([
  [0, false, /nothing to download/],
  [10_001, false, /10,001 events match, but one file holds at most 10,000/],
  [100_000, true, /More than 100,000 events match/],
])('%i events cannot be exported, and the reason is given', async (total, totalIsMinimum, reason) => {
  const { calls } = page(total, {}, { totalIsMinimum });
  open('/events');
  const view = await panel();
  expect(await view.findByText(reason)).toBeInTheDocument();
  const download = view.getByRole('button', { name: 'Download CSV' });
  expect(download).toHaveAttribute('aria-disabled', 'true');
  expect(download).toHaveAccessibleDescription(reason);
  await userEvent.click(download);
  expect(calls.filter(({ key }) => key === EXPORT)).toHaveLength(0);
});
test('a refused or lost export saves nothing and says so', async () => {
  const { routes } = page(3, { [EXPORT]: { status: 409, body: { error: 'export_in_progress' } } });
  open('/events?test=1');
  const view = await panel();
  expect(view.getByText('Test activity is included.')).toBeInTheDocument();
  await userEvent.click(view.getByRole('button', { name: 'Download CSV' }));
  expect(await view.findByRole('alert')).toHaveTextContent(/^No file was created\./);
  routes[EXPORT] = { unreachable: true };
  await userEvent.click(view.getByRole('button', { name: 'Download CSV' }));
  await waitFor(() => {
    expect(view.getByRole('alert')).toHaveTextContent('The server did not answer');
  });
  // A message about other filters would be wrong.
  await userEvent.click(screen.getByRole('button', { name: 'Oldest first' }));
  expect(view.queryByRole('alert')).toBeNull();
  routes[EXPORT] = EXPIRED;
  await userEvent.click(view.getByRole('button', { name: 'Download CSV' }));
  expect(await screen.findByText('Your session has ended. Sign in again to continue.')).toBeInTheDocument();
  expect(saved).toHaveLength(0);
});
test('a replaced CSRF token is fetched again once for an export', async () => {
  let token = 'csrf-one';
  const { calls } = page(3, {
    'GET /auth/session': () => ({ body: { ...session(), csrfToken: token } }),
    [EXPORT]: ({ headers }) =>
      headers.get('X-CSRF-Token') === 'csrf-two'
        ? { body: 'csv' }
        : { status: 403, body: { error: 'invalid_csrf_token' } },
  });
  open('/events');
  const view = await panel();
  token = 'csrf-two';
  await userEvent.click(view.getByRole('button', { name: 'Download CSV' }));
  expect(await view.findByText(/The file was created/)).toBeInTheDocument();
  expect(calls.filter(({ key }) => key === EXPORT)).toHaveLength(2);
});
test('closing the export or the details returns the focus', async () => {
  page(1, { [`GET /events/${E1}`]: { body: details() } });
  open('/events');
  const view = await panel();
  await userEvent.click(view.getByRole('button', { name: 'Close export' }));
  expect(screen.getByRole('button', { name: 'Export CSV' })).toHaveFocus();
  const row = await screen.findByRole('button', { name: /^View details/ });
  await userEvent.click(row);
  expect(await screen.findByRole('complementary', { name: 'Event details' })).toHaveFocus();
  expect(row.closest('tr')!.className).toContain('bg-selected');
  await userEvent.keyboard('{Escape}');
  expect(screen.queryByRole('complementary', { name: 'Event details' })).toBeNull();
  expect(screen.getByRole('button', { name: /^View details/ })).toHaveFocus();
});
test('the strip shows when matching events happened and how many there are in all', async () => {
  const { calls } = page(3, {
    'GET /events/activity': {
      body: activity({
        bucket: 'hour',
        points: [{ start: '2026-01-14T08:00:00Z', count: 3 }],
        from: '2026-01-14T00:00:00.000Z',
        to: '2026-01-15T00:00:00.000Z',
        of: 57,
      }),
    },
  });
  open('/events?period=custom&from=2026-01-14T00:00:00Z&to=2026-01-15T00:00:00Z&honeypot=cowrie-lab');
  const strip = await screen.findByRole('img', { name: 'Matching events per hour. The most in one hour is 3.' });
  expect(strip.querySelector('path')!.getAttribute('d')!.match(/M/g)).toHaveLength(1);
  expect(await screen.findByText(/of 57 match/)).toHaveTextContent('3 events of 57 match');
  const query = Object.fromEntries(calls.find(({ key }) => key === 'GET /events/activity')!.url.searchParams);
  expect(query).toMatchObject({ instanceId: 'cowrie-lab', timeZone: 'UTC', includeTestActivity: 'false' });
  expect(query).not.toHaveProperty('order');
});
