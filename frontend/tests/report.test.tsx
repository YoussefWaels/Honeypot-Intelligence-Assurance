import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, test, vi } from 'vitest';
import type { ActivityReport } from '@/api/types';
import { summarize } from '@/pages/activity-report';
import { alert, commandRule, EXPIRED, open, rule, signedIn } from './server';

const HOSTILE = '<img src=x onerror="window.pwned=1">\u202E',
  FAILED = { Passed: 13, Failed: 1, Warning: 0, 'Not Assessed': 1 };
const make = (over: Partial<ActivityReport> = {}): ActivityReport => ({
  generatedAt: '2026-01-14T10:00:00.000Z',
  from: '2026-01-07T00:00:00.000Z',
  to: '2026-01-14T10:00:00.000Z',
  includesTestActivity: false,
  totals: { events: 42, uniqueSourceIps: 3, failedLogins: 30, alerts: 1 },
  eventTypes: [
    { value: 'cowrie.login.failed', count: 30 },
    { value: HOSTILE, count: 12 },
  ],
  eventTypesTruncated: false,
  servicesTruncated: false,
  services: [
    { instanceId: 'cowrie-lab', service: 'ssh', count: 40 },
    { instanceId: 'cowrie-lab', service: null, count: 2 },
  ],
  alertLimit: 100,
  alerts: [alert],
  alertsByRule: [{ key: 'k', title: 'Repeated failed logins', severity: 'medium', count: 1 }],
  rules: [rule({ threshold: 8, windowSeconds: 300 }), commandRule({ enabled: false })],
  assurance: [
    {
      instanceId: 'cowrie-lab',
      name: 'Cowrie laboratory',
      honeypotType: 'cowrie',
      assessment: {
        assessmentId: 'a1',
        completedAt: '2026-01-14T09:00:30.000Z',
        overallResult: 'Failed',
        counts: FAILED,
        findings: [
          {
            checkId: 'c',
            title: 'Event freshness',
            status: 'Failed',
            findings: [HOSTILE],
            recommendation: 'Restart it.',
          },
        ],
      },
    },
    { instanceId: 'opencanary-lab', name: 'OpenCanary laboratory', honeypotType: 'opencanary', assessment: null },
  ],
  ...over,
});
const print = vi.fn();
beforeEach(() => {
  print.mockClear();
  window.print = print;
});
const button = () => screen.getByRole('button', { name: 'Print or save as PDF' });

test('the report has every section, its limits, and only plain text', async () => {
  const { calls } = signedIn({ 'GET /report': { body: make() } });
  const { baseElement } = open('/report'),
    paper = within(await screen.findByRole('article', { name: 'Honeypot activity report' }));
  expect(paper.getAllByRole('heading').map((heading) => heading.textContent)).toEqual([
    'Honeypot activity report',
    'Events',
    'Alerts',
    'Honeypot assurance',
    'Limits of this report',
  ]);
  expect(
    paper.getByText(
      'The honeypots recorded 42 events from 3 source IPs, and 1 alert was raised. 1 assurance check failed on Cowrie laboratory, and OpenCanary laboratory had no assessment.',
    ),
  ).toBeInTheDocument();
  // What the rule needed for these alerts, not what it needs now.
  expect(
    within(paper.getByRole('region', { name: 'Alerts by rule' }))
      .getAllByRole('row')
      .map((row) => row.textContent),
  ).toEqual([
    'RuleSeverityWhat it neededAlerts',
    'Repeated failed loginsMedium5 failed logins within 60 seconds (1 minute)1',
  ]);
  expect(
    paper.getByText('Rules when this report was created: 1 of 2 were switched on. Switched off: Download command.'),
  ).toBeInTheDocument();
  expect(paper.getByText('No assessment in this period').closest('tr')).toHaveTextContent('OpenCanary laboratory');
  expect(paper.getByText('Restart it.', { exact: false })).toBeInTheDocument();
  expect(paper.getByText('Left out')).toBeInTheDocument();
  expect(
    paper.getByText(
      /A period without events does not prove that nothing happened\. Passwords and other captured secrets are left out\./,
    ),
  ).toBeInTheDocument();
  expect(paper.getAllByText(/onerror=.*\\u\{202e\}/)).toHaveLength(2);
  expect(baseElement.querySelector('img, [onerror]')).toBeNull();
  await userEvent.click(button());
  expect(print).toHaveBeenCalledOnce();
  const query = calls.find(({ key }) => key === 'GET /report')!.url.searchParams;
  expect(query.get('includeTestActivity')).toBe('false');
  expect(query.has('to')).toBe(false);
});
test('cut lists say so, and an incomplete assessment never reads as a full pass', async () => {
  const partly = {
    assessmentId: 'a1',
    completedAt: '2026-01-14T09:00:30.000Z',
    overallResult: 'Not Assessed' as const,
    counts: { Passed: 13, Failed: 0, Warning: 0, 'Not Assessed': 0 },
    findings: [],
  };
  const report = make({
    eventTypesTruncated: true,
    servicesTruncated: true,
    assurance: [{ instanceId: 'cowrie-lab', name: 'Cowrie laboratory', honeypotType: 'cowrie', assessment: partly }],
  });
  expect(summarize(report)).toContain('No assurance check failed, but not every expected check was done.');
  signedIn({ 'GET /report': { body: report } });
  open('/report');
  const paper = within(await screen.findByRole('article', { name: 'Honeypot activity report' }));
  expect(paper.getByText('Only the 2 most frequent event types are listed.')).toBeInTheDocument();
  expect(paper.getByText('Only the first 2 honeypot and service pairs are listed.')).toBeInTheDocument();
  expect(paper.getByText('Partly assessed')).toBeInTheDocument();
  expect(paper.queryByText('All passed')).toBeNull();
});
test('a failed or unfinished report cannot be printed', async () => {
  const { routes } = signedIn({ 'GET /report': { status: 500, body: { error: 'internal_error' } } });
  open('/report');
  expect(await screen.findByRole('alert')).toHaveTextContent('The server could not complete the request.');
  expect(screen.queryByRole('article')).toBeNull();
  await userEvent.click(button());
  expect(print).not.toHaveBeenCalled();
  routes['GET /report'] = { body: make() };
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  await screen.findByRole('article');
  // An ended session leaves nothing behind.
  routes['GET /report'] = EXPIRED;
  await userEvent.click(screen.getByLabelText('Include test activity'));
  expect(await screen.findByText('Your session has ended. Sign in again to continue.')).toBeInTheDocument();
  expect(screen.queryByRole('article')).toBeNull();
});
test('a custom range is checked before it is sent', async () => {
  const { calls } = signedIn({ 'GET /report': { body: make() } }),
    asked = () => calls.filter(({ key }) => key === 'GET /report');
  open('/report');
  await screen.findByRole('article');
  await userEvent.click(screen.getByRole('button', { name: 'UTC' }));
  await userEvent.click(screen.getByRole('button', { name: 'Custom range' }));
  expect(screen.getByText('Enter a range to create the report.')).toBeInTheDocument();
  expect(button()).toHaveAttribute('aria-disabled', 'true');
  const enter = async (from: string, to: string) => {
    for (const [label, value] of [
      [/^From \(/, from],
      [/^To \(/, to],
    ] as const) {
      await userEvent.clear(screen.getByLabelText(label));
      if (value) await userEvent.type(screen.getByLabelText(label), value);
    }
    await userEvent.click(screen.getByRole('button', { name: 'Apply range' }));
  };
  const before = asked().length;
  for (const [from, to, message] of [
    ['', '2026-01-01T00:00', 'Enter a start.'],
    ['2026-01-02T00:00', '2026-01-01T00:00', 'The start must be before the end.'],
    ['2024-01-01T00:00', '2026-01-01T00:00', 'A report covers at most 366 days.'],
  ] as const) {
    await enter(from, to);
    expect(screen.getByRole('alert')).toHaveTextContent(message);
  }
  expect(asked()).toHaveLength(before);
  await enter('2026-01-01T00:00', '2026-01-08T00:00');
  await waitFor(() => {
    expect(Object.fromEntries(asked().at(-1)!.url.searchParams)).toEqual({
      from: '2026-01-01T00:00:00.000Z',
      to: '2026-01-08T00:00:00.000Z',
      includeTestActivity: 'false',
    });
  });
});
test('an empty period and a cut list of alerts say what they are', async () => {
  const { routes } = signedIn({
      'GET /report': {
        body: make({
          totals: { events: 0, uniqueSourceIps: 0, failedLogins: 0, alerts: 0 },
          eventTypes: [],
          services: [],
          alerts: [],
        }),
      },
    }),
    first = open('/report');
  expect(await screen.findByText('No activity met a detection rule in this period.')).toBeInTheDocument();
  expect(screen.getByText(/^No events were recorded in this period, and no alerts were raised\./)).toBeInTheDocument();
  first.unmount();
  routes['GET /report'] = {
    body: make({ totals: { events: 5000, uniqueSourceIps: 9, failedLogins: 4000, alerts: 140 } }),
  };
  open('/report');
  expect(await screen.findByText('Only the latest 1 of 140 alerts are listed.')).toBeInTheDocument();
});
test('the summary claims a pass only for what was assessed', () => {
  const totals = { events: 1, uniqueSourceIps: 1, failedLogins: 0, alerts: 0 },
    one = (name: string, counts: typeof FAILED | null) => ({
      instanceId: name,
      name,
      honeypotType: 'cowrie',
      assessment: counts && {
        assessmentId: 'a',
        completedAt: null,
        overallResult: 'Passed' as const,
        counts,
        findings: [],
      },
    }),
    passed = { Passed: 15, Failed: 0, Warning: 0, 'Not Assessed': 0 };
  expect(summarize({ totals, assurance: [one('A', passed), one('B', passed)] })).toMatch(
    /A and B passed every assurance check\.$/,
  );
  expect(summarize({ totals, assurance: [one('A', passed), one('B', null)] })).toMatch(
    /A passed every assurance check, and B had no assessment\.$/,
  );
  expect(summarize({ totals, assurance: [one('A', { ...passed, Passed: 14, 'Not Assessed': 1 })] })).toMatch(
    /No assurance check failed, but 1 check gave a warning or could not be assessed\.$/,
  );
  expect(summarize({ totals, assurance: [one('A', null)] })).toMatch(/it is not known whether the honeypots worked\.$/);
  expect(summarize({ totals, assurance: [] })).toMatch(/No honeypot is registered\.$/);
});
