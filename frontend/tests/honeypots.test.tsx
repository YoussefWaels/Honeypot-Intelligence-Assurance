import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';
import type { Honeypot, HoneypotOperation } from '@/api/types';
import { honeypotRole } from '@/components/honeypot';
import { honeypotHealth, operationalStatus } from '@/components/status';
import {
  event,
  honeypot,
  open,
  operation,
  overview,
  report,
  check,
  shown,
  signedIn,
  templates,
  unassessed,
  type Handler,
} from './server';

afterEach(() => {
  vi.useRealTimers();
});
const added = (over: Partial<Honeypot> = {}): Honeypot =>
  honeypot({
    instanceId: 'file-server-1a2b',
    name: 'Shared files',
    honeypotType: 'opencanary',
    template: 'file-server',
    sourceId: 'file-server-1a2b',
    expectedServices: [{ name: 'ftp', protocol: 'tcp', port: 2121 }],
    ...over,
  });
const stopped = { status: 'stopped', statusReason: 'operation', statusAsOf: '2026-01-14T10:00:20.000Z' } as const;
const REQUEST = 'POST /honeypots/cowrie-lab/operations',
  LIST = 'GET /honeypot-operations';
const page = (
  items: Honeypot[] = [honeypot()],
  operations: HoneypotOperation[] = [],
  more: Record<string, Handler> = {},
  removed: object[] = [],
) => signedIn({ 'GET /honeypots': { body: { items, removed } }, [LIST]: { body: { items: operations } }, ...more });
const asked = (calls: Array<{ key: string; body: string }>) =>
  calls.filter(({ key }) => key.startsWith('POST /honeypots')).map(({ key, body }) => [key, JSON.parse(body)]);
const button = (name: string) => screen.getByRole('button', { name });

test('a stopped honeypot is shown as stopped, and one that was started later is not called healthy', () => {
  expect(operationalStatus(honeypot(stopped))).toMatchObject({ tone: 'unknown', label: 'Stopped' });
  expect(honeypotHealth(honeypot(stopped))).toMatchObject({ tone: 'unknown', label: 'Stopped' });
  // The assessment that passed was made before it was started again.
  const started = honeypot({ status: 'available', statusReason: 'operation' });
  expect(operationalStatus(started)).toMatchObject({ tone: 'success', label: 'Running' });
  expect(honeypotHealth(started)).toMatchObject({ tone: 'unknown', label: 'Not assessed since it started' });
});
test('the description of a honeypot follows the services it offers', () => {
  const role = (...names: string[]) =>
    honeypotRole(added({ expectedServices: names.map((name) => ({ name, protocol: 'tcp', port: 1 })) }));
  expect([role('http'), role('ftp'), role('http', 'ftp'), honeypotRole(honeypot())]).toEqual([
    'Pretends to be a website with a login page',
    'Pretends to be a file server',
    'Pretends to be a web and file server',
    'Pretends to be a Linux server',
  ]);
});

test('stopping asks first, and then sends only the action', async () => {
  const { calls, routes } = page([honeypot()], [], {
    [REQUEST]: () => {
      routes[LIST] = { body: { items: [operation('pending')] } };
      return { status: 202, body: operation('pending') };
    },
  });
  open('/honeypots');
  await userEvent.click(await screen.findByRole('button', { name: 'Stop Cowrie laboratory' }));
  expect(screen.getByRole('heading', { name: 'Stop Cowrie laboratory?' })).toHaveFocus();
  expect(asked(calls)).toEqual([]);
  await userEvent.click(button('Keep it running'));
  expect(screen.queryByRole('heading', { name: 'Stop Cowrie laboratory?' })).toBeNull();
  expect(button('Stop Cowrie laboratory')).toHaveFocus();
  await userEvent.click(button('Stop Cowrie laboratory'));
  await userEvent.click(button('Stop honeypot'));
  expect(await screen.findByText('Waiting for the runner on this computer')).toBeInTheDocument();
  expect(screen.getByText('python infrastructure/assurance/assess.py --watch')).toBeInTheDocument();
  expect(asked(calls)).toEqual([[REQUEST, { action: 'stop' }]]);
  // Nothing else can be asked of it until this is finished.
  await userEvent.click(button('Restart Cowrie laboratory'));
  await userEvent.click(button('Stop Cowrie laboratory'));
  expect(asked(calls)).toHaveLength(1);
  expect(screen.queryByRole('button', { name: 'Stop honeypot' })).toBeNull();
});
test('only the actions that make sense are offered', async () => {
  page([
    honeypot(),
    added(stopped),
    honeypot({ instanceId: 'old', name: 'Old', status: 'unknown', statusReason: 'outdated' }),
  ]);
  open('/honeypots');
  await screen.findByRole('button', { name: 'Stop Cowrie laboratory' });
  const offered = (name: string) =>
    screen
      .getAllByRole('button')
      .map((one) => one.getAttribute('aria-label') ?? '')
      .filter((label) => label.endsWith(` ${name}`))
      .map((label) => label.split(' ')[0]);
  expect(offered('Cowrie laboratory')).toEqual(['Stop', 'Restart', 'Remove']);
  expect(offered('Shared files')).toEqual(['Start', 'Remove']);
  expect(offered('Old')).toEqual(['Start', 'Stop', 'Restart', 'Remove']);
  expect(screen.getByText('Stopped')).toBeInTheDocument();
});
test('starting and restarting need no confirmation', async () => {
  const { calls } = page([honeypot(), added(stopped)], [], {
    [REQUEST]: { status: 202, body: operation('pending', { action: 'restart' }) },
    'POST /honeypots/file-server-1a2b/operations': {
      status: 202,
      body: operation('pending', { operationId: 'o2', instanceId: 'file-server-1a2b', action: 'start' }),
    },
  });
  open('/honeypots');
  await userEvent.click(await screen.findByRole('button', { name: 'Restart Cowrie laboratory' }));
  await userEvent.click(button('Start Shared files'));
  await waitFor(() => {
    expect(asked(calls)).toEqual([
      [REQUEST, { action: 'restart' }],
      ['POST /honeypots/file-server-1a2b/operations', { action: 'start' }],
    ]);
  });
});
test('removing an added honeypot says what is deleted, and removing a laboratory one how it comes back', async () => {
  page([honeypot(), added()]);
  open('/honeypots');
  await userEvent.click(await screen.findByRole('button', { name: 'Remove Shared files' }));
  const first = screen.getByRole('region', { name: 'Remove Shared files?' });
  expect(first).toHaveTextContent('Its events, alerts and assessments stay.');
  expect(first).toHaveTextContent('This cannot be undone.');
  await userEvent.click(button('Keep it'));
  await userEvent.click(button('Remove Cowrie laboratory'));
  const second = screen.getByRole('region', { name: 'Remove Cowrie laboratory?' });
  expect(second).toHaveTextContent('register-lab');
  expect(second).not.toHaveTextContent('This cannot be undone.');
});
test('a refused or unanswered request never claims that anything happened', async () => {
  const { routes } = page([honeypot()], [], { [REQUEST]: { status: 409, body: { error: 'operation_in_progress' } } });
  open('/honeypots');
  await userEvent.click(await screen.findByRole('button', { name: 'Restart Cowrie laboratory' }));
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Not requested. Another change to this honeypot is not finished yet.',
  );
  routes[REQUEST] = { unreachable: true };
  await userEvent.click(button('Restart Cowrie laboratory'));
  expect(await screen.findByText(/it is not known whether the request was saved/)).toBeInTheDocument();
});

const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
test('the page follows an operation by itself and then shows the new status', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const { calls, routes } = page([honeypot()], [operation('pending')]),
    polls = () => calls.filter(({ key }) => key === LIST);
  open('/honeypots');
  expect(await screen.findByText('Waiting for the runner on this computer')).toBeInTheDocument();
  routes[LIST] = { body: { items: [operation('running')] } };
  await pass(3100);
  expect(await screen.findByText('Stopping')).toBeInTheDocument();
  routes[LIST] = { body: { items: [operation('succeeded')] } };
  routes['GET /honeypots'] = {
    body: { items: [honeypot({ ...stopped, operation: operation('succeeded') })], removed: [] },
  };
  await pass(3100);
  expect(await screen.findByText('It records nothing until it is started again. Its events stay.')).toBeInTheDocument();
  expect(await screen.findByRole('button', { name: 'Start Cowrie laboratory' })).toBeInTheDocument();
  const before = polls().length;
  await pass(20_000);
  expect(polls()).toHaveLength(before);
  // Waiting for a result does not keep the session open.
  expect(polls().every(({ headers }) => headers.get('X-Background') === '1')).toBe(true);
  expect(
    calls
      .filter(({ key }) => key === 'GET /honeypots')
      .at(-1)!
      .headers.get('X-Background'),
  ).toBe('1');
});
test.each([
  ['failed', 'not_ready', 'Could not be started', /did not answer in time/],
  ['failed', 'interrupted', 'Could not be started', /did not finish/],
  ['failed', 'something_new', 'Could not be started', /window of the runner/],
  ['expired', null, 'Request dropped', /nothing was changed/],
] as const)('a start that ended as %s with reason %s is explained', async (state, reason, title, text) => {
  page([honeypot()], [operation(state, { action: 'start', reason })]);
  open('/honeypots');
  expect(await screen.findByText(title)).toBeInTheDocument();
  expect(screen.getByText(text)).toBeInTheDocument();
  expect(button('Stop Cowrie laboratory')).toHaveAttribute('aria-disabled', 'false');
});
test('an old failure is not shown once a newer assessment says how the honeypot is, and an old success not at all', async () => {
  page(
    [honeypot({ statusAsOf: '2026-01-14T11:00:00.000Z' }), added()],
    [
      operation('failed'),
      operation('succeeded', { operationId: 'o2', instanceId: 'file-server-1a2b', action: 'start' }),
    ],
  );
  open('/honeypots');
  await screen.findByRole('button', { name: 'Stop Cowrie laboratory' });
  await waitFor(() => {
    expect(screen.queryByText('Could not be stopped')).toBeNull();
  });
  expect(screen.queryByText('Started')).toBeNull();
});

const form = async (used = 0, more: Record<string, Handler> = {}) => {
  const server = page([honeypot()], [], { 'GET /honeypot-templates': { body: templates(used) }, ...more });
  open('/honeypots');
  await userEvent.click(await screen.findByRole('button', { name: 'New honeypot' }));
  return server;
};
test('a new honeypot needs a template and a name', async () => {
  const creation = operation('pending', {
    action: 'create',
    instanceId: 'file-server-1a2b',
    template: 'file-server',
    name: 'Shared files',
  });
  const { calls, routes } = await form(1, {
    'POST /honeypots': () => {
      routes[LIST] = { body: { items: [creation] } };
      return { status: 202, body: creation };
    },
  });
  const templatesList = within(await screen.findByRole('radiogroup', { name: 'Template' }));
  expect(templatesList.getAllByRole('radio').map((one) => one.getAttribute('value'))).toEqual([
    'ssh-server',
    'file-server',
  ]);
  expect(screen.getByText('1 of 2 added honeypots exist.')).toBeInTheDocument();
  await userEvent.click(button('Create honeypot'));
  expect(screen.getByText('Choose a template.')).toBeInTheDocument();
  expect(screen.getByText('Enter a name.')).toBeInTheDocument();
  await userEvent.click(templatesList.getByRole('radio', { name: /File server/ }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Name' }), '<b>');
  await userEvent.click(button('Create honeypot'));
  expect(screen.getByText(/Start with a letter or number/)).toBeInTheDocument();
  expect(asked(calls)).toEqual([]);
  await userEvent.clear(screen.getByRole('textbox', { name: 'Name' }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Name' }), ' Shared files ');
  await userEvent.click(button('Create honeypot'));
  const waiting = await screen.findByRole('region', { name: 'Shared files' });
  expect(within(waiting).getByText('Waiting for the runner on this computer')).toBeInTheDocument();
  expect(asked(calls)).toEqual([['POST /honeypots', { template: 'file-server', name: 'Shared files' }]]);
  expect(screen.queryByRole('textbox', { name: 'Name' })).toBeNull();
});
test('a name in use is explained and what was entered stays', async () => {
  await form(0, { 'POST /honeypots': { status: 409, body: { error: 'name_in_use' } } });
  await userEvent.click(await screen.findByRole('radio', { name: /SSH server/ }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Name' }), 'Reception');
  await userEvent.click(button('Create honeypot'));
  expect(await screen.findByRole('alert')).toHaveTextContent('Another honeypot already has this name.');
  expect(screen.getByRole('textbox', { name: 'Name' })).toHaveValue('Reception');
});
test('no more can be added than this computer can run', async () => {
  await form(2);
  expect(await screen.findByText(/Remove one of them first/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Create honeypot' })).toBeNull();
});
test('a creation that failed says so without a honeypot', async () => {
  page(
    [honeypot()],
    [
      operation('failed', {
        action: 'create',
        instanceId: 'x',
        name: 'Shared files',
        reason: 'start_failed',
        requestedAt: new Date().toISOString(),
      }),
    ],
  );
  open('/honeypots');
  const failed = await screen.findByRole('region', { name: 'Shared files' });
  expect(within(failed).getByText('Could not be created')).toBeInTheDocument();
  expect(within(failed).getByText(/Nothing was left behind/)).toBeInTheDocument();
});

const GONE = {
  instanceId: 'file-server-1a2b',
  name: 'Shared files',
  honeypotType: 'opencanary',
  removedAt: '2026-01-14T10:00:20.000Z',
};
test('a removed honeypot keeps its name and leads to its events', async () => {
  page(
    [honeypot()],
    [],
    {
      'GET /honeypots/file-server-1a2b': { status: 404, body: { error: 'not_found' } },
      'GET /events': {
        body: {
          items: [event({ instanceId: 'file-server-1a2b', honeypotType: 'opencanary' })],
          nextCursor: null,
          includesTestActivity: false,
          total: 1,
          totalIsMinimum: false,
        },
      },
    },
    [GONE],
  );
  const first = open('/honeypots');
  const list = within(await screen.findByRole('list', { name: 'Removed honeypots' }));
  await userEvent.click(list.getByRole('link', { name: 'Events of Shared files' }));
  expect(shown.pathname).toBe('/events');
  expect((await screen.findAllByText('Shared files')).length).toBeGreaterThan(0);
  first.unmount();
  open('/honeypots/file-server-1a2b');
  expect(await screen.findByRole('heading', { name: 'Shared files was removed' })).toBeInTheDocument();
});
test('a honeypot can be controlled on its own page too', async () => {
  const { calls } = page([honeypot()], [], {
    'GET /honeypots/cowrie-lab': { body: honeypot() },
    [REQUEST]: { status: 202, body: operation('pending', { action: 'restart' }) },
  });
  open('/honeypots/cowrie-lab');
  await userEvent.click(await screen.findByRole('button', { name: 'Restart Cowrie laboratory' }));
  expect(await screen.findByText('Waiting for the runner on this computer')).toBeInTheDocument();
  expect(asked(calls)).toEqual([[REQUEST, { action: 'restart' }]]);
});
test('the overview says that a honeypot is stopped instead of showing old results as current', async () => {
  const passed = report([check('one', 'Passed')]);
  signedIn({
    'GET /overview': { body: overview([honeypot(stopped)], { recentAlerts: [] }) },
    'GET /honeypots': { body: { items: [honeypot(stopped)], removed: [] } },
    'GET /honeypots/cowrie-lab/assessments/latest': { body: { report: passed } },
  });
  open();
  expect(await screen.findByRole('link', { name: 'Cowrie laboratory is stopped' })).toBeInTheDocument();
  expect(await screen.findByText('Stopped')).toBeInTheDocument();
  expect(screen.queryByText('Nothing needs you')).toBeNull();
  expect(screen.queryByText('All passed')).toBeNull();
});
test('the list of honeypots still explains one without an assessment', async () => {
  page([unassessed()]);
  open('/honeypots');
  expect(await screen.findByText('Unknown')).toBeInTheDocument();
});
test('a honeypot that is run elsewhere has no controls', async () => {
  page([honeypot({ managementMode: 'external' })]);
  open('/honeypots');
  expect(
    await screen.findByText('It is run outside this project, so it cannot be controlled here.'),
  ).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Stop Cowrie laboratory' })).toBeNull();
});
test('a honeypot that was created and then removed is only reported as removed', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const of = (action: 'create' | 'remove', state: HoneypotOperation['state']) =>
    operation(state, {
      operationId: action,
      action,
      instanceId: GONE.instanceId,
      name: action === 'create' ? GONE.name : null,
    });
  const { routes } = page([honeypot()], [of('create', 'running')]);
  open('/honeypots');
  expect(await screen.findByText('Creating')).toBeInTheDocument();
  routes[LIST] = { body: { items: [of('remove', 'running'), of('create', 'succeeded')] } };
  await pass(3100);
  expect(await screen.findByText('Created')).toBeInTheDocument();
  routes[LIST] = { body: { items: [of('remove', 'succeeded'), of('create', 'succeeded')] } };
  routes['GET /honeypots'] = { body: { items: [honeypot()], removed: [GONE] } };
  await pass(3100);
  expect(
    await screen.findByText('It is no longer listed here. Its events, alerts and assessments stay.'),
  ).toBeInTheDocument();
  expect(screen.queryByText('Created')).toBeNull();
});
test('the overview names a removed honeypot whose events it counts', async () => {
  const base = overview([honeypot()]);
  page(
    [honeypot()],
    [],
    {
      'GET /overview': {
        body: {
          ...base,
          breakdown: {
            ...base.breakdown,
            instances: [
              { value: 'cowrie-lab', count: 40 },
              { value: 'file-server-1a2b', count: 2 },
            ],
          },
        },
      },
    },
    [GONE],
  );
  open();
  expect(await screen.findByRole('link', { name: /^Shared files/ })).toBeInTheDocument();
});
