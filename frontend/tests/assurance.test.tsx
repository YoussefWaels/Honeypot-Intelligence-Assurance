import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test, vi } from 'vitest';
import type { AssessmentRequest, CheckComparison, Report } from '@/api/types';
import { assessment, check, EXPIRED, honeypot, open, report, requested, shown, signedIn, type Handler } from './server';

const COMMAND = 'python infrastructure/assurance/assess.py --watch', LATEST = 'GET /honeypots/cowrie-lab/assessments/latest', HISTORY = 'GET /honeypots/cowrie-lab/assessments', REQUEST = 'GET /honeypots/cowrie-lab/assessment-requests/latest', START = 'POST /honeypots/cowrie-lab/assessment-requests';
const page = (request: AssessmentRequest | null, latest: Report | null = report([check('one', 'Passed')]), more: Record<string, Handler> = {}) => signedIn({ 'GET /honeypots': { body: { items: [honeypot()] } }, [LATEST]: { body: { report: latest } }, [HISTORY]: { body: { items: [], nextBefore: null } }, [REQUEST]: { body: { request } }, ...more });
const start = () => screen.findByRole('button', { name: 'Start assessment of Cowrie laboratory' });

test('checks that were not assessed stay visible whatever the overall result', async () => {
  for (const overallResult of ['Failed', 'Warning'] as const) {
    page(null, report([check('one', 'Passed'), check('two', overallResult, { findings: ['It stopped'], recommendation: 'Restart it.', evidence: { restartCount: 4 } }), check('three', 'Not Assessed', { category: 'pipeline' }), check('four', 'Passed', { category: 'network' })], { overallResult }));
    const { unmount } = open('/assurance');
    expect(await screen.findByText('Not assessed: Check three')).toBeInTheDocument();
    const totals = within(screen.getByLabelText('Checks by status'));
    expect(['Passed', 'Warning', 'Failed', 'Not Assessed'].map((status) => totals.getByText(status).nextSibling!.textContent)).toEqual(['2', overallResult === 'Warning' ? '1' : '0', overallResult === 'Failed' ? '1' : '0', '1']);
    // Areas in a fixed order. Only those where everything passed start closed.
    expect(screen.getAllByRole('heading', { level: 3 }).map((heading) => [heading.textContent, heading.closest('details')!.open])).toEqual([['Health', true], ['Network', false], ['Event pipeline', true]]);
    expect(within(screen.getByText('Check three').closest('li')!).getByText('Not Assessed')).toHaveAttribute('data-tone', 'unknown');
    expect(screen.getByText('Restart it.')).toBeInTheDocument();
    expect(screen.getByText('Restart count').nextSibling).toHaveTextContent('4');
    unmount();
  }
});
test('the honeypot filter is kept in the address', async () => {
  const { routes } = page(null);
  routes['GET /honeypots'] = { body: { items: [honeypot(), honeypot({ instanceId: 'other', name: 'Other' })] } };
  open('/assurance');
  await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Honeypot' }), await screen.findByRole('option', { name: 'Cowrie laboratory' }));
  expect(shown.search).toBe('?honeypot=cowrie-lab');
  expect(screen.queryByRole('link', { name: 'Other' })).toBeNull();
});

test('a new request waits for the runner and never looks like a running assessment', async () => {
  const { calls, routes } = page(null, null, { [START]: () => { routes[REQUEST] = { body: { request: requested('pending') } }; return { status: 202, body: requested('pending') }; } });
  open('/assurance');
  await userEvent.click(await start());
  expect(await screen.findByText('Waiting for the assessment runner')).toBeInTheDocument();
  expect(screen.getByText(/The assessment has not started/)).toBeInTheDocument();
  expect(screen.getByText(COMMAND)).toBeInTheDocument();
  expect(screen.queryByText('Assessment running')).toBeNull();
  expect(calls.find(({ key }) => key === START)!.headers.get('X-CSRF-Token')).toBe('csrf-one');
  await userEvent.click(await start());
  expect(calls.filter(({ key }) => key === START)).toHaveLength(1);
});
test.each<[AssessmentRequest['state'], string, RegExp]>([['running', 'Assessment running', /The runner started it/], ['interrupted', 'Assessment interrupted', /has no overall result/], ['expired', 'Request expired', /nothing was assessed/], ['completed', 'Requested assessment completed', /Requested .* completed/]])('explains a request that is %s', async (state, title, text) => {
  page(requested(state));
  open('/assurance');
  const box = (await screen.findByText(title)).parentElement!;
  expect(box).toHaveTextContent(text);
  expect(within(box).queryByText(COMMAND)).toBeNull();
  if (state === 'completed') expect(within(box).getByText('Warning')).toHaveAttribute('data-tone', 'warning');
  if (state === 'interrupted') expect(within(box).getByRole('link')).toHaveAttribute('href', '/assurance/reports/a2');
  expect(await start()).toHaveAttribute('aria-disabled', String(state === 'running'));
});
test('an old request is not shown beside a newer report', async () => {
  page(requested('expired', { requestedAt: '2026-01-10T00:00:00.000Z' }));
  open('/assurance');
  await screen.findByText('Check one');
  expect(screen.queryByText('Request expired')).toBeNull();
});
test('a refused request, an unreadable state and an ended session are explained', async () => {
  const { routes } = page(null, null, { [START]: { status: 500, body: { error: 'internal_error' } } });
  const first = open('/assurance');
  await userEvent.click(await start());
  expect(await screen.findByRole('alert')).toHaveTextContent('The assessment was not requested.');
  routes[START] = EXPIRED;
  await userEvent.click(await start());
  expect(await screen.findByText('Your session has ended. Sign in again to continue.')).toBeInTheDocument();
  first.unmount();
  routes[REQUEST] = { status: 500, body: { error: 'internal_error' } };
  open('/assurance');
  expect(await screen.findByRole('alert')).toHaveTextContent('The server could not complete the request.');
  expect(screen.queryByText('Waiting for the assessment runner')).toBeNull();
});

const clock = () => { vi.useFakeTimers({ shouldAdvanceTime: true }); };
const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
test('follows a request to its report, only with requests that do not extend the session', async () => {
  clock();
  const { routes, calls } = page(requested('pending'));
  open('/assurance');
  await screen.findByText('Waiting for the assessment runner');
  await screen.findByText('Check one');
  const before = calls.length;
  routes[REQUEST] = { body: { request: requested('running') } };
  await pass(5500);
  expect(screen.getByText('Assessment running')).toBeInTheDocument();
  routes[REQUEST] = { body: { request: requested('completed') } };
  routes[LATEST] = { body: { report: report([check('two', 'Warning')], { assessmentId: 'a2', completedAt: '2026-01-14T10:01:00.000Z', overallResult: 'Warning' }) } };
  await pass(5500);
  expect(await screen.findByText('Requested assessment completed')).toBeInTheDocument();
  expect(await screen.findByText('Check two')).toBeInTheDocument();
  await pass(60_000);
  const after = calls.slice(before);
  expect(after.filter(({ key }) => key === REQUEST)).toHaveLength(2);
  expect(after.length).toBeGreaterThan(3);
  expect(after.filter(({ headers }) => headers.get('X-Background') !== '1').map(({ key }) => key)).toEqual([]);
});
test('stops asking after 15 minutes, while hidden and when the page is left', async () => {
  clock();
  const { calls } = page(requested('pending')), polls = () => calls.filter(({ key }) => key === REQUEST).length;
  open('/assurance');
  await screen.findByText('Waiting for the assessment runner');
  await pass(10_500);
  expect(polls()).toBe(3);
  const hidden = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
  await pass(30_000);
  expect(polls()).toBe(3);
  hidden.mockRestore();
  await pass(15 * 60_000);
  expect(screen.getByText(/This page stopped checking after 15 minutes/)).toBeInTheDocument();
  const stopped = polls();
  await pass(60_000);
  expect(polls()).toBe(stopped);
  act(() => { screen.getByRole('button', { name: 'Check again' }).click(); });
  await pass(5500);
  expect(polls()).toBeGreaterThan(stopped);
  expect(screen.queryByText(/stopped checking/)).toBeNull();
  act(() => { screen.getByRole('link', { name: 'Events' }).click(); });
  const left = polls();
  await pass(30_000);
  expect(polls()).toBe(left);
});
test('a waiting page still signs out when it has been idle', async () => {
  clock();
  const { routes } = page(requested('pending'));
  open('/assurance');
  await screen.findByText('Waiting for the assessment runner');
  await pass(14 * 60_000);
  routes['GET /auth/session'] = EXPIRED;
  await pass(16 * 60_000 + 10_000);
  expect(screen.getByText(/session has ended/)).toBeInTheDocument();
});

test('history shows every state, and two completed assessments can be compared', async () => {
  page(null, null, { [HISTORY]: { body: { nextBefore: null, items: [assessment('a3'), assessment('a2', { state: 'interrupted', overallResult: null, completedAt: null }), assessment('a1', { overallResult: 'Failed' }), assessment('a0')] } }, 'GET /assessments/comparison': { status: 409, body: { error: 'assessment_conflict' } } });
  open('/assurance/history/cowrie-lab');
  const rows = within(await screen.findByRole('region', { name: 'Assessments' }));
  expect(rows.getByText('Interrupted')).toHaveAttribute('data-tone', 'unknown');
  const boxes = rows.getAllByRole('checkbox');
  expect(boxes).toHaveLength(3);
  expect(screen.getByRole('button', { name: 'Compare selected' })).toBeDisabled();
  await userEvent.click(boxes[0]!); await userEvent.click(boxes[1]!);
  expect(boxes[2]).toBeDisabled();
  await userEvent.click(screen.getByRole('button', { name: 'Compare selected' }));
  expect(shown.pathname + shown.search).toBe('/assurance/compare?first=a3&second=a1');
  expect(await screen.findByRole('alert')).toHaveTextContent('These assessments cannot be compared');
});
test('the comparison highlights only what changed', async () => {
  const row = (checkId: string, change: CheckComparison['change'], earlier: CheckComparison['earlier'], later: CheckComparison['later'], findingsChanged = false): CheckComparison => ({ checkId, title: `Check ${checkId}`, change, findingsChanged, earlier, later });
  page(null, null, { 'GET /assessments/comparison': { body: { instanceId: 'cowrie-lab', earlier: assessment('a1'), later: assessment('a2', { overallResult: 'Failed' }), checks: [row('same', 'unchanged', check('same', 'Passed'), check('same', 'Passed')), row('worse', 'worsened', check('worse', 'Passed'), check('worse', 'Failed', { findings: ['Stopped'], recommendation: 'Restart it.' })),
    row('lost', 'no longer assessed', check('lost', 'Passed'), check('lost', 'Not Assessed')), row('found', 'unchanged', check('found', 'Warning', { findings: ['A'] }), check('found', 'Warning', { findings: ['B'] }), true), row('new', 'only in later', null, check('new', 'Passed'))] } } });
  open('/assurance/compare?first=a1&second=a2');
  expect(await screen.findByText('4 of 5 checks changed')).toBeInTheDocument();
  expect(screen.queryByText('Check same')).toBeNull();
  const item = (name: string) => screen.getByRole('heading', { name }).closest('li')!;
  expect(item('Check worse')).toHaveTextContent(/Worsened.*Earlier.*Passed.*Later.*Failed.*Stopped.*Restart it\./);
  expect(within(item('Check lost')).getByText('Not Assessed')).toHaveAttribute('data-tone', 'unknown');
  expect(item('Check found')).toHaveTextContent('Same status, different findings');
  expect(item('Check new')).toHaveTextContent('Not in this assessment');
  await userEvent.click(screen.getByRole('button', { name: 'All checks' }));
  expect(item('Check same')).toHaveAttribute('data-changed', 'false');
  expect(item('Check worse')).toHaveAttribute('data-changed', 'true');
  expect(shown.search).toContain('show=all');
});
test('a full report shows hostile text as plain text, and an unfinished one has no result', async () => {
  const HOSTILE = '<img src=x onerror="window.pwned=1">\u202E';
  page(null, null, { 'GET /assessments/a2': { body: report([check('one', 'Failed', { findings: [HOSTILE], recommendation: HOSTILE, evidence: { banner: HOSTILE } })], { assessmentId: 'a2', state: 'interrupted', overallResult: null, completedAt: null, notes: ['This assessment is interrupted'] }) }, 'GET /assessments/bad': { status: 404, body: { error: 'not_found' } } });
  const { baseElement, unmount } = open('/assurance/reports/a2');
  expect(await screen.findByText('Interrupted')).toHaveAttribute('data-tone', 'unknown');
  expect(screen.getByText('No, interrupted')).toBeInTheDocument();
  expect(screen.getAllByText(/onerror=.*\\u\{202e\}/)).toHaveLength(3);
  expect(baseElement.querySelector('img, [onerror]')).toBeNull();
  unmount();
  open('/assurance/reports/bad');
  expect(await screen.findByRole('heading', { name: 'Report not found' })).toBeInTheDocument();
});
