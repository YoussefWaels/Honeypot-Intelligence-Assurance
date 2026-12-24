import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test } from 'vitest';
import { formatWindow } from '@/lib/time';
import {
  alert,
  alertDetails,
  commandRule,
  E1,
  details,
  evidence as failed,
  EXPIRED,
  honeypot,
  open,
  rule as settings,
  shown,
  signedIn,
  type Handler,
} from './server';

const E2 = '00000000-0000-4000-8000-000000000002',
  E3 = '00000000-0000-4000-8000-000000000003';
const none = { body: { from: '', to: '', total: 0, items: [] } },
  SETTINGS = {
    'GET /detection-rules': { body: { items: [settings(), commandRule()] } },
    'GET /detection-rules/k/revisions': { body: { items: [settings()] } },
  };
const list = (items = [alert], nextCursor: string | null = null) => ({
  body: { items, nextCursor, total: items.length ? 30 : 0, includesTestActivity: false },
});
const asked = (calls: ReturnType<typeof signedIn>['calls']) =>
  Object.fromEntries(calls.findLast(({ key }) => key === 'GET /alerts')!.url.searchParams);

test('alert filters work together, survive a reload and stay out of the address', async () => {
  const { calls } = signedIn({ ...SETTINGS, 'GET /alerts': list() }),
    first = open('/alerts?period=all');
  expect(await screen.findByText('30 alerts')).toBeInTheDocument();
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Severity' }), 'Medium');
  await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Rule' }), 'Repeated failed logins');
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Honeypot' }), 'Cowrie laboratory');
  await userEvent.type(screen.getByLabelText('Source IP'), '192.0.2.10{Enter}');
  const all = {
    severity: 'medium',
    rule: 'k',
    instanceId: 'cowrie-lab',
    sourceIp: '192.0.2.10',
    includeTestActivity: 'false',
    limit: '25',
  };
  await waitFor(() => {
    expect(asked(calls)).toEqual(all);
  });
  expect(shown.pathname + shown.search).toBe(
    '/alerts?period=all&honeypot=cowrie-lab&severity=medium&rule=k&with=sourceIp',
  );
  const entry = shown;
  first.unmount();
  calls.length = 0;
  const second = open(entry);
  await waitFor(() => {
    expect(asked(calls)).toEqual(all);
  });
  second.unmount();
  calls.length = 0;
  // A link opened in a new tab says what is missing.
  open('/alerts?with=sourceIp&severity=nonsense&rule=%3Cb%3E');
  expect(await screen.findByText(/Missing: source IP/)).toBeInTheDocument();
  await waitFor(() => {
    expect(asked(calls)).toMatchObject({ limit: '25' });
  });
  expect(asked(calls)).not.toHaveProperty('severity');
  expect(asked(calls)).not.toHaveProperty('rule');
});
test('alerts are paged, and a new filter starts again', async () => {
  const { calls } = signedIn({
    ...SETTINGS,
    'GET /alerts': ({ url }) => list([alert], url.searchParams.has('cursor') ? null : 'next'),
  });
  open('/alerts');
  await userEvent.click(await screen.findByRole('button', { name: 'Next' }));
  expect(await screen.findByText('Page 2')).toBeInTheDocument();
  await waitFor(() => {
    expect(screen.getByRole('button', { name: 'Previous' })).toBeEnabled();
  });
  await userEvent.click(screen.getByLabelText('Include test activity'));
  await waitFor(() => {
    expect(asked(calls)).toMatchObject({ includeTestActivity: 'true' });
  });
  expect(asked(calls)).not.toHaveProperty('cursor');
});
test('without alerts the page says what raises one, and how many rules are on', async () => {
  const { routes } = signedIn({
    ...SETTINGS,
    'GET /alerts': list([]),
    'GET /detection-rules': { body: { items: [settings(), commandRule({ enabled: false })] } },
  });
  const first = open('/alerts?period=all');
  expect(
    await screen.findByText(
      /An alert is raised when the activity of one source IP meets a rule. 1 of 2 rules are switched on./,
    ),
  ).toBeInTheDocument();
  expect(screen.getByText('No alerts yet')).toBeInTheDocument();
  first.unmount();
  routes['GET /detection-rules'] = { body: { items: [settings({ enabled: false }), commandRule({ enabled: false })] } };
  open('/alerts');
  expect(
    await screen.findByText(/meets a rule. Every rule is switched off, so no alerts are raised./),
  ).toBeInTheDocument();
});

const byCommand = {
  ...alert,
  severity: 'high',
  matches: { count: 1, countIsMinimum: true, lastAt: alert.observedFrom, offsetsMs: [0] },
  observedTo: alert.observedFrom,
  rule: {
    ...alert.rule,
    key: 'download_command',
    title: 'Download command',
    category: 'Commands',
    unit: 'download command',
    units: 'download commands',
    threshold: 1,
    windowSeconds: 600,
  },
};
test('an alert of another rule uses the words of that rule', async () => {
  const command = failed({
    username: null,
    password: null,
    eventType: 'cowrie.command.input',
    message: 'CMD: wget http://192.0.2.1/<b>x</b>',
  });
  signedIn({
    ...SETTINGS,
    'GET /alerts': list([byCommand]),
    'GET /alerts/b1': {
      body: {
        ...byCommand,
        rule: { ...byCommand.rule, explanation: 'Finds downloads.', meaning: 'Often malware.' },
        evidence: [command],
      },
    },
    'GET /alerts/b1/correlations': none,
  });
  const { baseElement } = open('/alerts');
  expect(await screen.findByText('1 download command')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('link', { name: 'Download command' }));
  expect(
    await screen.findByRole('heading', { level: 1, name: 'Download command from 192.0.2.10' }),
  ).toBeInTheDocument();
  const card = (name: string) => screen.getByRole('heading', { name }).parentElement!;
  expect(card('What was observed')).toHaveTextContent('1 download command, from 192.0.2.10 on Cowrie laboratory.');
  expect(card('What this may mean')).toHaveTextContent('Often malware.This is an interpretation, not proof.');
  expect(card('What this may mean')).toHaveTextContent('Cowrie only simulates one');
  expect(card('How the rule was met')).toHaveTextContent('One download command is enough.');
  const table = within(card('Evidence events'));
  expect(table.getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual([
    'No.',
    'Time',
    'Event',
    'Message',
    'Details',
  ]);
  expect(table.getByText('CMD: wget http://192.0.2.1/<b>x</b>')).toBeInTheDocument();
  expect(baseElement).not.toHaveTextContent(/failed login/);
  expect(baseElement.querySelector('bdi b')).toBeNull();
});
test('a sequence and different values are described as such', async () => {
  const sequence = {
      ...alert.rule,
      kind: 'sequence' as const,
      title: 'Login accepted after failures',
      threshold: 2,
      windowSeconds: 600,
    },
    evidence = [E1, E2, E3].map((eventId, n) => failed({ eventId, time: `2026-01-14T08:15:0${n}.000000Z` }));
  const { routes } = signedIn({
    ...SETTINGS,
    'GET /alerts/b1/correlations': none,
    'GET /alerts/b1': {
      body: alertDetails({
        evidence,
        matches: { count: 3, countIsMinimum: true, lastAt: alert.observedTo, offsetsMs: [0, 1000, 3000] },
        rule: { ...alertDetails().rule, ...sequence },
      }),
    },
  });
  const first = open('/alerts/b1');
  expect(
    await screen.findByRole('img', {
      name: /^An accepted login after 2 or more failed logins from .*The accepted login came after 3 seconds and raised the alert\.$/,
    }),
  ).toBeInTheDocument();
  expect(screen.getByText(/All came well within the time window of 600 seconds/)).toBeInTheDocument();
  first.unmount();
  routes['GET /alerts/b1'] = {
    body: alertDetails({
      evidence,
      matches: { count: 3, countIsMinimum: true, lastAt: alert.observedTo, offsetsMs: [0, 1000, 3000] },
      rule: {
        ...alertDetails().rule,
        kind: 'distinct',
        unit: 'user name',
        units: 'user names',
        threshold: 3,
        windowSeconds: 300,
      },
    }),
  };
  open('/alerts/b1');
  expect(
    await screen.findByText(
      /The rule needs 3 different user names within 300 seconds \(5 minutes\)\. This source reached that in 3 seconds on /,
    ),
  ).toBeInTheDocument();
});

test('an alert keeps facts and interpretation apart, and lists its evidence in order', async () => {
  const evidence = [
    failed({ eventId: E1, time: '2026-01-14T08:15:00.000001Z' }),
    failed({ eventId: E2, time: '2026-01-14T08:15:01.000000Z' }),
    failed({ eventId: E3, time: '2026-01-14T08:15:03.000000Z' }),
  ];
  signedIn({
    ...SETTINGS,
    'GET /alerts/b1': {
      body: alertDetails({ evidence, rule: { ...alertDetails().rule, threshold: 3, windowSeconds: 90 } }),
    },
    'GET /alerts/b1/correlations': none,
    [`GET /events/${E2}`]: { body: details({ eventId: E2 }) },
  });
  open('/alerts/b1');
  const card = async (name: string) => (await screen.findByRole('heading', { name })).parentElement!;
  const observed = await card('What was observed'),
    meaning = await card('What this may mean');
  expect(observed).toHaveTextContent('3 failed logins from one source IP on one honeypot within 90 seconds.');
  expect(observed).toHaveTextContent('192.0.2.10');
  expect(observed).not.toHaveTextContent(/attack|suspicious|guess|may warrant/i);
  expect(meaning).toHaveTextContent('This is an interpretation, not proof.');
  // The settings are those of the alert, not the current ones.
  const rule = await card('How the rule was met');
  expect(rule).toHaveTextContent('90 seconds');
  await waitFor(() => {
    expect(rule).toHaveTextContent('The rule now uses 5 failed logins within 60 seconds (1 minute).');
  });
  const items = within(await card('Evidence events'))
    .getAllByRole('row')
    .slice(1);
  expect(items.map((item) => item.querySelector('time')!.dateTime)).toEqual(evidence.map(({ time }) => time));
  await userEvent.click(within(items[1]!).getByRole('button'));
  expect(
    await within(await screen.findByRole('dialog', { name: 'Event details' })).findByText('Recorded attributes'),
  ).toBeInTheDocument();
  expect(shown.pathname + shown.search).toBe(`/alerts/b1?event=${E2}`);
  expect(screen.queryByRole('button', { name: /block|respond|remediate|resolve|dismiss/i })).toBeNull();
});
test('related activity names other honeypots and is not called proof', async () => {
  const item = (publicationId: string, instanceId: string) => ({
    publicationId,
    instanceId,
    time: '2026-01-14T08:20:00.000000Z',
    honeypotType: 'x',
    category: 'service interaction',
    protocol: 'http',
  });
  signedIn({
    ...SETTINGS,
    'GET /alerts/b1': { body: alertDetails() },
    'GET /alerts/b1/correlations': {
      body: {
        ...none.body,
        total: 1,
        items: [
          {
            from: '2026-01-14T08:15:00.000000Z',
            to: '2026-01-14T08:20:00.000000Z',
            eventCount: 6,
            instances: [
              { instanceId: 'cowrie-lab', honeypotType: 'cowrie' },
              { instanceId: 'opencanary-lab', honeypotType: 'opencanary' },
            ],
            evidence: [item(E1, 'cowrie-lab'), item(E2, 'opencanary-lab')],
            evidenceTruncated: false,
          },
        ],
      },
    },
  });
  open('/alerts/b1');
  expect(
    await screen.findByText('6 related events on Cowrie laboratory and OpenCanary laboratory'),
  ).toBeInTheDocument();
  expect(within(screen.getByRole('region', { name: 'Events on other honeypots' })).getAllByRole('button')).toHaveLength(
    1,
  );
  expect(screen.getByText(/Related does not mean the same person or attacker/)).toBeInTheDocument();
});
test('an unknown alert and failed related activity are explained', async () => {
  signedIn({
    ...SETTINGS,
    'GET /alerts/b1': { body: alertDetails() },
    'GET /alerts/b1/correlations': { status: 422, body: { error: 'selection_too_large' } },
    'GET /alerts/bad': { status: 400, body: { error: 'invalid_request' } },
  });
  const first = open('/alerts/b1');
  expect(await screen.findByRole('alert')).toHaveTextContent('Too many events match.');
  first.unmount();
  open('/alerts/bad');
  expect(await screen.findByRole('heading', { name: 'Alert not found' })).toBeInTheDocument();
});
test('hostile text in evidence and related activity stays plain text', async () => {
  const HOSTILE = '<img src=x onerror="window.pwned=1"><a href="https://evil.example/">x</a>\u202E';
  signedIn({
    ...SETTINGS,
    'GET /alerts/b1': {
      body: alertDetails({
        evidence: [
          failed({ username: HOSTILE, password: HOSTILE, message: HOSTILE, eventType: HOSTILE, service: HOSTILE }),
        ],
      }),
    },
    'GET /alerts/b1/correlations': {
      body: {
        ...none.body,
        total: 1,
        items: [
          {
            from: '2026-01-14T08:15:00Z',
            to: '2026-01-14T08:20:00Z',
            eventCount: 2,
            instances: [],
            evidence: [
              {
                publicationId: E2,
                time: '2026-01-14T08:20:00Z',
                instanceId: 'other',
                category: 'other',
                protocol: HOSTILE,
              },
            ],
            evidenceTruncated: false,
          },
        ],
      },
    },
  });
  const { baseElement } = open('/alerts/b1');
  await screen.findByRole('region', { name: 'Events on other honeypots' });
  expect(screen.getAllByText(/onerror=.*\\u\{202e\}/)).toHaveLength(4);
  expect(baseElement.querySelector('img, [onerror], a[href*="evil"]')).toBeNull();
});

const input = (name: string) => screen.getByRole('textbox', { name });
const enter = async (name: string, value: string) => {
  await userEvent.clear(input(name));
  if (value) await userEvent.type(input(name), value);
};
const review = () => userEvent.click(screen.getByRole('button', { name: 'Save rule' }));
async function form(put: Handler, more: Record<string, Handler> = {}) {
  const server = signedIn({ ...SETTINGS, ...more, 'PUT /detection-rules/k': put });
  open('/alerts/settings/k');
  await screen.findByRole('textbox', { name: 'Failed logins' });
  return { ...server, saved: () => server.calls.filter(({ key }) => key === 'PUT /detection-rules/k') };
}
test('invalid settings are explained and never sent', async () => {
  const { saved } = await form({ body: settings() });
  for (const value of ['', '1', '101', '5.5', '-5', '1e1', 'abc']) {
    await enter('Failed logins', value);
    await review();
    expect(screen.getByText('Enter a whole number from 2 to 100.')).toBeInTheDocument();
    expect(input('Failed logins')).toHaveAttribute('aria-invalid', 'true');
  }
  await enter('Failed logins', '5');
  for (const value of ['0', '86401']) {
    await enter('Within, in seconds', value);
    await review();
    expect(screen.getByText('Enter a whole number from 1 to 86,400.')).toBeInTheDocument();
  }
  await enter('Within, in seconds', '60');
  await review();
  expect(screen.getByRole('alert')).toHaveTextContent('These values are already in use.');
  expect(screen.queryByRole('button', { name: 'Change rule' })).toBeNull();
  expect(saved()).toHaveLength(0);
});
test('settings are saved only after confirmation, with the revision that was reviewed and the CSRF token', async () => {
  const updated = settings({ revisionId: 'r2', threshold: 7 }),
    { saved, routes } = await form(() => {
      routes['GET /detection-rules'] = { body: { items: [updated] } };
      routes['GET /detection-rules/k/revisions'] = { body: { items: [updated, settings()] } };
      return { body: updated };
    });
  await enter('Failed logins', '7');
  await review();
  expect(screen.getByRole('heading', { name: 'Change the rule to 7 failed logins within 60 seconds?' })).toHaveFocus();
  expect(screen.getByText('5 failed logins, changes to')).toBeInTheDocument();
  expect(saved()).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Keep current rule' }));
  expect(saved()).toHaveLength(0);
  await review();
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText('Saved. Events analysed from now on use these settings.')).toBeInTheDocument();
  expect(saved()).toHaveLength(1);
  expect(JSON.parse(saved()[0]!.body)).toEqual({
    baseRevisionId: 'r1',
    enabled: true,
    threshold: 7,
    windowSeconds: 60,
  });
  expect(saved()[0]!.headers.get('X-CSRF-Token')).toBe('csrf-one');
  await waitFor(() => {
    expect(
      within(screen.getByRole('list', { name: 'Rule history' }))
        .getAllByRole('listitem')
        .map((row) => row.textContent?.includes('In use')),
    ).toEqual([true, false]);
  });
});
test('a conflicting edit is not overwritten, and can be reviewed again', async () => {
  const theirs = settings({ revisionId: 'r9', threshold: 20 }),
    { saved, routes } = await form(({ body }) =>
      JSON.parse(body).baseRevisionId === 'r9'
        ? { body: settings({ revisionId: 'r10', threshold: 7 }) }
        : { status: 409, body: { error: 'settings_changed' } },
    );
  await enter('Failed logins', '7');
  await review();
  routes['GET /detection-rules'] = { body: { items: [theirs] } };
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/^Not saved: the settings were changed by someone else/)).toBeInTheDocument();
  expect(input('Failed logins')).toHaveValue('7');
  expect(await screen.findByText(/by 20 failed logins within/)).toBeInTheDocument();
  await review();
  expect(screen.getByText('20 failed logins, changes to')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/^Saved\./)).toBeInTheDocument();
  expect(saved().map(({ body }) => JSON.parse(body).baseRevisionId)).toEqual(['r1', 'r9']);
});
test('saving with an expired session, a lost answer or a wrong token never claims success', async () => {
  const { routes } = await form({ unreachable: true });
  await enter('Failed logins', '7');
  await review();
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/it is not known whether the change was saved/)).toBeInTheDocument();
  routes['PUT /detection-rules/k'] = { status: 403, body: { error: 'invalid_csrf_token' } };
  await review();
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText(/^Not saved\. Your sign-in has changed/)).toBeInTheDocument();
  routes['PUT /detection-rules/k'] = EXPIRED;
  await review();
  await userEvent.click(screen.getByRole('button', { name: 'Change rule' }));
  expect(await screen.findByText('Your session has ended. Sign in again to continue.')).toBeInTheDocument();
  expect(screen.queryByText('Detection rules')).toBeNull();
});

const RULES = {
  ...SETTINGS,
  'GET /detection-rules': {
    body: {
      items: [
        settings(),
        settings({
          key: 'names',
          title: 'Many user names tried',
          alerts: 0,
          kind: 'distinct',
          unit: 'user name',
          units: 'user names',
          threshold: 10,
          windowSeconds: 300,
        }),
        commandRule(),
      ],
    },
  },
};
test('every rule is listed under its category with a switch and its alerts', async () => {
  signedIn(RULES);
  open('/alerts/settings');
  const guessing = within(await screen.findByRole('list', { name: 'Password attacks' })),
    commands = within(screen.getByRole('list', { name: 'Commands' }));
  expect(
    guessing.getAllByRole('switch').map((one) => [one.getAttribute('aria-label'), one.getAttribute('aria-checked')]),
  ).toEqual([
    ['Repeated failed logins', 'true'],
    ['Many user names tried', 'true'],
  ]);
  expect(guessing.getByText('10 different user names within 300 seconds')).toBeInTheDocument();
  expect(commands.getByText('Finds downloads.')).toBeInTheDocument();
  expect(commands.getByText('No alerts')).toBeInTheDocument();
  expect(screen.getByText(/All 3 rules are switched on\./)).toBeInTheDocument();
  await userEvent.click(guessing.getByRole('link', { name: '2 alerts of Repeated failed logins' }));
  expect(shown.pathname + shown.search).toBe('/alerts?period=all&rule=k');
});
test('a switch changes only its own rule, keeps its numbers and says what happened', async () => {
  const off = commandRule({ enabled: false, revisionId: 'c2' }),
    { calls, routes } = signedIn({
      ...RULES,
      'PUT /detection-rules/download_command': () => {
        routes['GET /detection-rules'] = { body: { items: [settings(), off] } };
        return { body: off };
      },
    });
  open('/alerts/settings');
  await userEvent.click(await screen.findByRole('switch', { name: 'Download command' }));
  expect(
    await screen.findByText(
      'Download command is now switched off. It raises no more alerts, and its existing alerts stay.',
    ),
  ).toBeInTheDocument();
  expect(screen.getByRole('switch', { name: 'Download command' })).toHaveAttribute('aria-checked', 'false');
  expect(screen.getByRole('switch', { name: 'Repeated failed logins' })).toHaveAttribute('aria-checked', 'true');
  const sent = calls.filter(({ key }) => key.startsWith('PUT'));
  expect(sent.map(({ key, body, headers }) => [key, JSON.parse(body), headers.get('X-CSRF-Token')])).toEqual([
    [
      'PUT /detection-rules/download_command',
      { baseRevisionId: 'c1', enabled: false, threshold: 1, windowSeconds: 600 },
      'csrf-one',
    ],
  ]);
});
test('a switch that could not be saved stays as it was', async () => {
  const { routes } = signedIn({
    ...RULES,
    'PUT /detection-rules/k': { status: 409, body: { error: 'settings_changed' } },
  });
  open('/alerts/settings');
  await userEvent.click(await screen.findByRole('switch', { name: 'Repeated failed logins' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Not saved: Repeated failed logins was changed by someone else in the meantime.',
  );
  expect(screen.getByRole('switch', { name: 'Repeated failed logins' })).toHaveAttribute('aria-checked', 'true');
  routes['PUT /detection-rules/k'] = { unreachable: true };
  await userEvent.click(screen.getByRole('switch', { name: 'Repeated failed logins' }));
  expect(await screen.findByText(/it is not known whether the change was saved/)).toBeInTheDocument();
});
test('a rule that always needs one event has only a time to change, and an unknown rule is explained', async () => {
  signedIn({
    ...RULES,
    'GET /detection-rules/download_command/revisions': { body: { items: [commandRule()], truncated: false } },
  });
  const first = open('/alerts/settings/download_command');
  await screen.findByRole('textbox', { name: 'Same alert for, in seconds' });
  await enter('Same alert for, in seconds', '60');
  expect(screen.queryByRole('textbox', { name: 'Download commands' })).toBeNull();
  await review();
  expect(screen.getByRole('heading', { name: 'Change the time to 60 seconds?' })).toHaveFocus();
  first.unmount();
  open('/alerts/settings/nothing');
  expect(await screen.findByRole('heading', { name: 'Rule not found' })).toBeInTheDocument();
});
test('windows are shown in seconds with whole larger units', () => {
  expect([1, 45, 60, 90, 300, 3600, 86_400].map(formatWindow)).toEqual([
    '1 second',
    '45 seconds',
    '60 seconds (1 minute)',
    '90 seconds',
    '300 seconds (5 minutes)',
    '3,600 seconds (1 hour)',
    '86,400 seconds (24 hours)',
  ]);
});
const GONE = {
  instanceId: 'file-server-1a2b',
  name: 'Shared files',
  honeypotType: 'opencanary',
  removedAt: '2026-01-14T10:00:20.000Z',
};
test('the alerts of a removed honeypot can still be found', async () => {
  const { calls } = signedIn({
    ...SETTINGS,
    'GET /alerts': list(),
    'GET /honeypots': { body: { items: [honeypot()], removed: [GONE] } },
  });
  open('/alerts?honeypot=file-server-1a2b');
  const filter = await screen.findByRole('combobox', { name: 'Honeypot' });
  await waitFor(() => {
    expect(filter).toHaveDisplayValue('Shared files (removed)');
  });
  expect(asked(calls)).toMatchObject({ instanceId: 'file-server-1a2b' });
  await userEvent.selectOptions(filter, 'Cowrie laboratory');
  await userEvent.selectOptions(filter, 'Shared files (removed)');
  await waitFor(() => {
    expect(shown.search).toBe('?honeypot=file-server-1a2b');
  });
});
test('an alert that counted all honeypots together does not name only one of them', async () => {
  const several = {
    ...byCommand,
    rule: {
      ...byCommand.rule,
      key: 'several_honeypots',
      title: 'Several honeypots contacted',
      kind: 'distinct',
      unit: 'honeypot',
      units: 'honeypots',
      threshold: 2,
    },
    matches: { ...byCommand.matches, count: 2 },
  };
  signedIn({
    ...SETTINGS,
    'GET /detection-rules': { body: { items: [settings({ key: 'several_honeypots', acrossHoneypots: true })] } },
    'GET /alerts/b1': {
      body: {
        ...several,
        rule: { ...several.rule, explanation: 'Finds it.', meaning: 'Perhaps.' },
        evidence: [failed()],
      },
    },
    'GET /alerts/b1/correlations': none,
  });
  open('/alerts/b1');
  await waitFor(() => {
    expect(screen.getByRole('region', { name: 'Summary' })).toHaveTextContent('on all honeypots together.');
  });
});
