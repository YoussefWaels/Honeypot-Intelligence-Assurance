import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, test } from 'vitest';
import type { AssessmentSummary, CheckStatus } from '@/api/types';
import { assessmentStatus, checkStatus, honeypotHealth, StatusBadge } from '@/components/status';
import { visibleText } from '@/components/captured';
import { fillBuckets, formatTime, periodStart } from '@/lib/time';
import { E1, details, event, events, honeypot, open, overview, signedIn, unassessed } from './server';

const latest = honeypot().latestAssessment!;
test('only a current, available honeypot that passed every check is healthy', () => {
  expect(honeypotHealth(honeypot())).toMatchObject({ tone: 'success', label: 'Healthy' });
  const result = (overallResult: CheckStatus | null, state: AssessmentSummary['state'] = 'completed') => honeypotHealth(honeypot({ latestAssessment: { ...latest, overallResult, state } }));
  expect(result('Warning')).toMatchObject({ tone: 'warning', label: 'Warnings' });
  expect(result('Failed')).toMatchObject({ tone: 'danger', label: 'Checks failed' });
  expect(result('Not Assessed')).toMatchObject({ tone: 'unknown', label: 'Partly assessed' });
  expect(result(null, 'interrupted').tone).toBe('unknown');
  expect(honeypotHealth(honeypot({ status: 'unavailable' }))).toMatchObject({ tone: 'danger', label: 'Unavailable' });
  expect(honeypotHealth(honeypot({ status: 'unknown', statusReason: 'outdated' }))).toMatchObject({ tone: 'unknown', label: 'Outdated' });
  expect(honeypotHealth(honeypot({ status: 'unknown', statusReason: 'not_assessed' }))).toMatchObject({ tone: 'unknown', label: 'Unknown' });
  expect(honeypotHealth(unassessed())).toMatchObject({ tone: 'unknown', label: 'Not assessed' });
  expect(honeypotHealth(honeypot({ status: 'new-status' as never })).tone).toBe('unknown');
});
test('Not Assessed never looks like Passed', () => {
  const { container } = render(<>{(['Passed', 'Warning', 'Failed', 'Not Assessed'] as const).map((status) => <StatusBadge key={status} {...checkStatus(status)} />)}</>);
  const badges = [...container.children];
  expect(badges.map((badge) => badge.textContent)).toEqual(['Passed', 'Warning', 'Failed', 'Not Assessed']);
  expect(new Set(badges.map((badge) => badge.querySelector('svg')!.innerHTML)).size).toBe(4);
  expect(badges[3]!.className).toContain('border-dashed');
  expect(badges[3]!.className).not.toContain('success');
  expect(checkStatus('Something new' as never).tone).toBe('unknown');
  expect(assessmentStatus({ ...latest, state: 'running', overallResult: null })).toEqual({ tone: 'unknown', label: 'Running' });
});

test('the overview shows the API numbers and counts only healthy honeypots', async () => {
  signedIn();
  open();
  const card = async (name: string) => within((await screen.findByRole('heading', { name })).parentElement!);
  expect((await card('Events')).getByText('42')).toBeInTheDocument();
  expect((await card('Alerts')).getByText('1')).toBeInTheDocument();
  expect((await card('Healthy honeypots')).getByText('1/2').className).not.toContain('success');
  expect(screen.getByText('Healthy')).toBeInTheDocument();
  expect(screen.getByText('Not assessed')).toBeInTheDocument();
  expect(within(screen.getByRole('navigation', { name: 'Main' })).getAllByRole('link').map((link) => link.textContent)).toEqual(['Overview', 'Honeypots', 'Events', 'Alerts', 'Assurance']);
});
test('empty data gives explanations, not an empty chart', async () => {
  signedIn({ 'GET /overview': { body: overview([], { totals: { events: 0, uniqueSourceIps: 0, honeypots: 0, alerts: 0 }, activity: { bucket: 'day', points: [] }, recentAlerts: [] }) } });
  open();
  expect(await screen.findByText('No events in this period')).toBeInTheDocument();
  expect(screen.getByText('No alerts in this period')).toBeInTheDocument();
  expect(screen.getByText('0/0').className).not.toContain('success');
});
test('an error replaces old data and can be retried', async () => {
  const { routes } = signedIn();
  const good = routes['GET /overview']!;
  open();
  await screen.findByText('Repeated failed logins');
  routes['GET /overview'] = { status: 500, body: { error: 'internal_error' } };
  await userEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('The server could not complete the request.');
  expect(screen.queryByText('Repeated failed logins')).toBeNull();
  routes['GET /overview'] = good;
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByText('Repeated failed logins')).toBeInTheDocument();
});
test('a wrong filter says so, and an unknown honeypot or page is explained', async () => {
  signedIn({ 'GET /events': { status: 400, body: { error: 'invalid_request' } } });
  const { unmount } = open('/events');
  expect(await screen.findByRole('alert')).toHaveTextContent('The filters are not valid.');
  unmount();
  const second = open('/honeypots/missing');
  expect(await screen.findByRole('heading', { name: 'Honeypot not found' })).toBeInTheDocument();
  second.unmount();
  open('/experiments');
  expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument();
});

const HOSTILE = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script><a href="javascript:alert(1)">http://evil.example/</a>';
test('hostile content stays plain text everywhere', async () => {
  signedIn({ 'GET /events': { body: events([event({ message: HOSTILE, service: HOSTILE, eventType: HOSTILE })]) }, 'GET /event-filters': { body: { instances: [HOSTILE], eventTypes: [HOSTILE], services: [HOSTILE] } }, [`GET /events/${E1}/raw`]: { body: { eventId: E1, receivedAt: '', rawEvent: HOSTILE } },
    [`GET /events/${E1}`]: { body: details({ message: HOSTILE, service: HOSTILE, eventType: HOSTILE, sessionId: HOSTILE, attributes: { [HOSTILE]: HOSTILE, direction: 'abc\u202Egpj.exe' } }) } });
  const { baseElement } = open('/events?event=nonsense');
  await userEvent.click(await screen.findByRole('button', { name: /^View details of the event/ }));
  const dialog = await screen.findByRole('dialog', { name: 'Event details' });
  expect((await within(dialog).findAllByText(HOSTILE)).length).toBe(4);
  expect(dialog.querySelector('pre')!.textContent).toContain('onerror=');
  expect(dialog.querySelector('pre')!.textContent).toContain('abc\\u{202e}gpj.exe');
  expect(baseElement.querySelector('img, script, iframe, [onerror], a[href*="evil"], a[href^="javascript"]')).toBeNull();
  expect((window as { pwned?: number }).pwned).toBeUndefined();
});
test('hidden and direction-changing characters are written out', () => {
  expect(visibleText('a\u0000b\u001b[31m\u202Ec\u200bd\u2066')).toBe('a\\u{0}b\\u{1b}[31m\\u{202e}c\\u{200b}d\\u{2066}');
  expect(visibleText('two\nlines\tمرحبا 日本')).toBe('two\nlines\tمرحبا 日本');
});

test('events are paged forwards and back, and a new filter starts again', async () => {
  const { calls } = signedIn({ 'GET /events': ({ url }) => ({ body: events([event({ message: url.searchParams.has('cursor') ? 'second page' : 'first page' })], { nextCursor: url.searchParams.has('cursor') ? null : 'next', total: 30 }) }) });
  open('/events');
  await screen.findByText('first page');
  await userEvent.click(screen.getByRole('button', { name: 'Next' }));
  await screen.findByText('second page');
  expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
  await userEvent.click(screen.getByRole('button', { name: 'Previous' }));
  await screen.findByText('first page');
  await userEvent.click(screen.getByRole('button', { name: 'Next' }));
  await screen.findByText('second page');
  await userEvent.click(screen.getByLabelText('Include test activity'));
  await screen.findByText('first page');
  const last = calls.findLast(({ key }) => key === 'GET /events')!.url.searchParams;
  expect(last.get('includeTestActivity')).toBe('true');
  expect(last.has('cursor')).toBe(false);
});
test('honeypot details list every check with its status', async () => {
  const check = (checkId: string, status: CheckStatus) => ({ checkId, category: 'health', status, title: `Check ${checkId}`, explanation: 'Is it running?', startedAt: latest.startedAt, endedAt: latest.startedAt, findings: ['A finding'], evidence: { restartCount: 0, findings: ['A finding'] }, recommendation: 'Look at it.' });
  signedIn({ 'GET /honeypots/cowrie-lab': { body: honeypot() }, 'GET /honeypots/cowrie-lab/assessments/latest': { body: { report: { ...latest, overallResult: 'Not Assessed', counts: { Passed: 1, Failed: 0, Warning: 0, 'Not Assessed': 1 }, instanceId: 'cowrie-lab', notAssessed: ['two'], notes: [], checks: [check('one', 'Passed'), check('two', 'Not Assessed')] } } } });
  open('/honeypots/cowrie-lab');
  expect(await screen.findByRole('heading', { name: 'Cowrie laboratory' })).toBeInTheDocument();
  expect(await screen.findByText('1 passed, 1 not assessed')).toBeInTheDocument();
  expect(screen.getByText('Not assessed: Check two')).toBeInTheDocument();
  expect(within(screen.getByText('Check two').closest('li')!).getByText('Not Assessed')).toHaveAttribute('data-tone', 'unknown');
  expect(within(screen.getByText('Check one').closest('li')!).getAllByText('A finding')).toHaveLength(1);
});

test('times are local or UTC, and the switch changes them', async () => {
  signedIn();
  open();
  await screen.findByText('Repeated failed logins');
  const time = () => screen.getByText('Repeated failed logins').closest('li')!.querySelector('time')!;
  expect(time()).toHaveTextContent(formatTime('2026-01-14T08:15:04.000Z', 'local'));
  expect(time().title).toBe('14 Jan 2026, 08:15:04 UTC');
  await userEvent.click(screen.getByRole('button', { name: 'UTC' }));
  expect(time()).toHaveTextContent('14 Jan 2026, 08:15:04 UTC');
});
test('a period without a record is not zero, and periods start on whole units', () => {
  const now = Date.parse('2026-01-14T10:20:00Z');
  expect(periodStart('24h', now)).toBe('2026-01-13T11:00:00.000Z');
  expect(periodStart('7d', now)).toBe('2026-01-08T00:00:00.000Z');
  expect(periodStart('all', now)).toBeUndefined();
  expect(fillBuckets([{ start: '2026-01-13T00:00:00Z', count: 4 }, { start: '2026-01-14T00:00:00Z', count: 0 }], 'day', '2026-01-12T00:00:00.000Z', now).map(({ count }) => count)).toEqual([null, 4, 0]);
});
