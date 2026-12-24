import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test } from 'vitest';
import { eventsLink, readSearch } from '@/lib/search';
import { formatDay, fromField, toField } from '@/lib/time';
import { alert, alertDetails, details, E1, event, events, honeypot, open, overview, shown, signedIn } from './server';

const PAGE = { 'GET /events': { body: events([event()]) } };
const asked = (calls: ReturnType<typeof signedIn>['calls']) =>
  Object.fromEntries(calls.findLast(({ key }) => key === 'GET /events')!.url.searchParams);
const choose = async (label: string, option: string) => {
  await userEvent.selectOptions(
    await screen.findByRole('combobox', { name: label }),
    await screen.findByRole('option', { name: option }),
  );
};

test('each filter alone, then all together', async () => {
  const { calls } = signedIn(PAGE),
    at = (query: object) =>
      waitFor(() => {
        expect(asked(calls)).toMatchObject(query);
      });
  open('/events?period=all');
  await screen.findByRole('button', { name: /^View details/ });
  expect(asked(calls)).toEqual({ includeTestActivity: 'false', order: 'newest', limit: '25' });
  const steps: Array<[() => Promise<void>, object]> = [
    [() => choose('Honeypot', 'Cowrie laboratory'), { instanceId: 'cowrie-lab' }],
    [() => choose('Event type', 'Page requested (3000)'), { eventType: '3000' }],
    [() => choose('Service', 'HTTP'), { service: 'http' }],
    [
      async () => {
        await userEvent.type(screen.getByLabelText('Source IP'), '192.0.2.10{Enter}');
      },
      { sourceIp: '192.0.2.10' },
    ],
    [
      async () => {
        await userEvent.click(screen.getByLabelText('Include test activity'));
      },
      { includeTestActivity: 'true' },
    ],
  ];
  for (const [step, query] of steps) {
    await step();
    await at(query);
    expect(Object.keys(asked(calls))).toHaveLength(3 + ('includeTestActivity' in query ? 0 : 1));
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(shown.search).toBe('');
    expect(shown.state).toMatchObject({ captured: {} });
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull();
    await choose('Period', 'All time');
  }
  for (const [step] of steps) await step();
  await at(Object.assign({}, ...steps.map(([, query]) => query)));
});
test('captured values stay out of the address but survive a reload', async () => {
  const { calls } = signedIn(PAGE);
  const first = open('/events');
  await choose('Event type', 'Login failed (cowrie.login.failed)');
  await userEvent.type(screen.getByLabelText('Source IP'), '192.0.2.10{Enter}');
  await waitFor(() => {
    expect(asked(calls)).toMatchObject({ sourceIp: '192.0.2.10', eventType: 'cowrie.login.failed' });
  });
  expect(shown.search).toBe('?with=sourceIp+eventType');
  // A reload starts with the same history entry.
  const entry = shown;
  first.unmount();
  calls.length = 0;
  open(entry);
  await waitFor(() => {
    expect(asked(calls)).toMatchObject({ sourceIp: '192.0.2.10', eventType: 'cowrie.login.failed' });
  });
  expect(screen.queryByText('Some filters are not applied.')).toBeNull();
});
test('a new tab says which filters are missing', async () => {
  const { calls } = signedIn(PAGE);
  open('/events?with=sourceIp+eventType&honeypot=cowrie-lab');
  expect(await screen.findByText(/Missing: source IP, event type/)).toBeInTheDocument();
  expect(asked(calls)).toMatchObject({ instanceId: 'cowrie-lab' });
});
test('unusable addresses fall back to safe values', () => {
  const read = (address: string, state?: unknown) => readSearch(new URLSearchParams(address), state);
  expect(read('period=constructor&order=x&view=y&relatedTo=x&relation=source&event=<b>')).toMatchObject({
    search: { period: '7d', order: 'newest', view: 'list' },
    eventId: null,
  });
  expect(read('relatedTo=x&relation=source').search.related).toBeUndefined();
  expect(read('period=custom&from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z').search.period).toBe('7d');
  expect(read('with=service', { captured: { service: 5 }, cursors: 'x' })).toMatchObject({
    missing: ['service'],
    cursors: [],
  });
  const link = eventsLink({
    period: 'custom',
    from: '2026-01-01T00:00:00.000Z',
    sourceIp: '192.0.2.1',
    service: 'secret-value',
  });
  expect(JSON.stringify(link.to)).not.toMatch(/192\.0\.2|secret/);
  expect(read((link.to as { search: string }).search, link.state).search).toMatchObject({
    period: 'custom',
    from: '2026-01-01T00:00:00.000Z',
    sourceIp: '192.0.2.1',
    service: 'secret-value',
  });
});
test('a wrong address or range is explained and not sent', async () => {
  const { calls } = signedIn(PAGE);
  open('/events');
  await screen.findByRole('button', { name: /^View details/ });
  const before = calls.length;
  for (const wrong of ['999.1.1.1', '192.0.02.10', '1.2.3', 'abc', '::g']) {
    await userEvent.clear(screen.getByLabelText('Source IP'));
    await userEvent.type(screen.getByLabelText('Source IP'), `${wrong}{Enter}`);
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a complete IPv4 or IPv6 address.');
  }
  await choose('Period', 'Custom range');
  await userEvent.clear(screen.getByLabelText(/^From/));
  await userEvent.click(screen.getByRole('button', { name: 'Apply range' }));
  expect(screen.getByText('Enter a start or an end.')).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText(/^From/), '2026-01-02T00:00');
  await userEvent.type(screen.getByLabelText(/^To/), '2026-01-01T00:00');
  await userEvent.click(screen.getByRole('button', { name: 'Apply range' }));
  expect(screen.getByText('The start must be before the end.')).toBeInTheDocument();
  expect(calls).toHaveLength(before);
});
test('a custom range is read in the chosen time zone', async () => {
  const { calls } = signedIn(PAGE);
  open('/events');
  await userEvent.click(await screen.findByRole('button', { name: 'UTC' }));
  await choose('Period', 'Custom range');
  const from = screen.getByLabelText('From (UTC)');
  await userEvent.clear(from);
  await userEvent.type(from, '2026-01-13T00:00');
  await userEvent.type(screen.getByLabelText('To (UTC)'), '2026-01-14T12:30');
  await userEvent.click(screen.getByRole('button', { name: 'Apply range' }));
  await waitFor(() => {
    expect(asked(calls)).toMatchObject({ from: '2026-01-13T00:00:00.000Z', to: '2026-01-14T12:30:00.000Z' });
  });
  for (const zone of ['local', 'utc'] as const)
    expect(fromField(toField('2026-07-14T12:30:00.000Z', zone), zone)).toBe('2026-07-14T12:30:00.000Z');
  expect(fromField('', 'utc')).toBeUndefined();
});
test('the timeline groups events by day in the chosen zone', async () => {
  signedIn({
    'GET /events': {
      body: events([
        event({ eventId: 'a', time: '2026-01-14T23:30:00.000000Z' }),
        event({ eventId: 'b', time: '2026-01-14T00:10:00.000000Z', sourceIp: null, service: null, testActivity: true }),
        event({ eventId: 'c', time: '2026-01-13T12:00:00.000000Z' }),
      ]),
    },
  });
  open('/events?view=timeline&test=1');
  await userEvent.click(await screen.findByRole('button', { name: 'UTC' }));
  const day = await screen.findByRole('region', { name: 'Wednesday, 14 January 2026 (UTC)' });
  expect(
    within(day)
      .getAllByRole('listitem')
      .map((item) => item.querySelector('time')!.textContent),
  ).toEqual(['23:30:00', '00:10:00']);
  expect(within(day).getAllByText('Not available')).toHaveLength(1);
  expect(within(day).getByText('Test')).toBeInTheDocument();
  expect(screen.getByText('Test activity is included.')).toBeInTheDocument();
  expect(formatDay('2026-01-13T12:00:00Z', 'utc')).toBe('Tuesday, 13 January 2026 (UTC)');
});
test('the total is shown, and is a minimum when counting stopped', async () => {
  signedIn({ 'GET /events': { body: events([event()], { total: 100_000, totalIsMinimum: true }) } });
  open('/events');
  expect(await screen.findByText('More than 100,000 events')).toBeInTheDocument();
});

test('the raw event is loaded only on request, once, and forgotten when hidden', async () => {
  const { calls, routes } = signedIn({
    ...PAGE,
    [`GET /events/${E1}`]: { body: details() },
    [`GET /events/${E1}/raw`]: { status: 500, body: { error: 'internal_error' } },
  });
  const views = () => calls.filter(({ key }) => key.endsWith('/raw')).length;
  open(`/events?event=${E1}`);
  const dialog = within(await screen.findByRole('complementary', { name: 'Event details' })),
    button = await dialog.findByRole('button', { name: 'Show original record' });
  expect(dialog.getByText(/can contain passwords that attackers typed/)).toBeInTheDocument();
  expect(views()).toBe(0);
  await userEvent.click(button);
  expect(await dialog.findByRole('alert')).toHaveTextContent('The server could not complete the request.');
  routes[`GET /events/${E1}/raw`] = { body: { eventId: E1, receivedAt: '', rawEvent: '{"password":"captured-one"}' } };
  await userEvent.click(dialog.getByRole('button', { name: 'Show original record' }));
  expect(await dialog.findByText('{"password":"captured-one"}')).toBeInTheDocument();
  expect(views()).toBe(2);
  await userEvent.click(dialog.getByRole('button', { name: 'Hide original record' }));
  expect(dialog.queryByText(/captured-one/)).toBeNull();
});
test('details link to alerts and related activity without the shared values', async () => {
  const { calls } = signedIn({
    ...PAGE,
    [`GET /events/${E1}`]: { body: details({ sessionId: 'captured-session', alerts: [alert] }) },
  });
  open(`/events?event=${E1}`);
  expect(await screen.findByRole('link', { name: 'Repeated failed logins' })).toHaveAttribute('href', '/alerts/b1');
  await userEvent.click(screen.getByRole('link', { name: 'Same session' }));
  expect(await screen.findByText(/does not prove that the same attacker/)).toBeInTheDocument();
  expect(screen.queryByRole('complementary', { name: 'Event details' })).toBeNull();
  await waitFor(() => {
    expect(asked(calls)).toMatchObject({ relatedTo: E1, relation: 'session', order: 'oldest' });
  });
  expect(shown.search + JSON.stringify(shown.state)).not.toContain('captured-session');
});
test('overview items open the matching page with the same period and test setting', async () => {
  const { calls } = signedIn({
    ...PAGE,
    'GET /overview': { body: overview([honeypot()], { includesTestActivity: true }) },
    'GET /alerts/b1': { body: alertDetails() },
  });
  open('/?period=all&test=1');
  await userEvent.click(await screen.findByRole('link', { name: 'Login failed' }));
  await waitFor(() => {
    expect(asked(calls)).toEqual({
      includeTestActivity: 'true',
      order: 'newest',
      limit: '25',
      eventType: 'cowrie.login.failed',
    });
  });
  expect(shown.search).not.toContain('cowrie.login');
  await userEvent.click(screen.getByRole('link', { name: 'Overview' }));
  await userEvent.click(await screen.findByRole('link', { name: '6 failed logins on Cowrie' }));
  expect(
    await screen.findByRole('heading', { level: 1, name: '192.0.2.10 failed to log in 6 times in 20 seconds' }),
  ).toBeInTheDocument();
  expect(shown.pathname).toBe('/alerts/b1');
});
test('breakdowns add up to the total and show missing values as not available', async () => {
  signedIn({
    'GET /overview': {
      body: overview([honeypot({ latestAssessment: null, status: 'unknown', statusReason: 'never_assessed' })], {
        breakdown: {
          instances: [],
          categories: [],
          services: [
            { value: 'ssh', count: 40 },
            { value: null, count: 2 },
          ],
          sources: [],
          eventTypes: Array.from({ length: 8 }, (_, n) => ({ value: `type-${n}`, count: 5 })),
        },
      }),
    },
  });
  open();
  expect((await screen.findByText('All others')).closest('p')).toHaveTextContent('All others17');
  expect(
    within(screen.getByRole('heading', { name: 'By service' }).parentElement!)
      .getByText('Not available')
      .closest('li'),
  ).toHaveTextContent('Not available2');
  expect(await screen.findByText('No assessment yet')).toBeInTheDocument();
});
test('empty results say why', async () => {
  signedIn({ 'GET /events': { body: events([]) } });
  const { unmount } = open('/events?honeypot=cowrie-lab');
  expect(await screen.findByText('No events match')).toBeInTheDocument();
  expect(screen.getByText('0 events')).toBeInTheDocument();
  unmount();
  open('/events?period=all');
  expect(await screen.findByText('No events recorded')).toBeInTheDocument();
});
