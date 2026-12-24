import { render } from '@testing-library/react';
import { MemoryRouter, useLocation, type Location } from 'react-router';
import { vi } from 'vitest';
import type {
  Alert,
  AlertDetails,
  AssessmentRequest,
  AssessmentSummary,
  Check,
  CheckStatus,
  DetectionRule,
  EventDetails,
  EventActivity,
  EventPage,
  EventSummary,
  Evidence,
  Honeypot,
  HoneypotOperation,
  HoneypotStatus,
  HoneypotTemplates,
  Overview,
  PastAssessment,
  Report,
  Retention,
  Session,
  SourceActivity,
  Week,
} from '@/api/types';
import { App } from '@/app';

export const E1 = '00000000-0000-4000-8000-000000000001';
export const session = (): Session => ({
  user: { username: 'test-user', role: 'administrator' },
  csrfToken: 'csrf-one',
  expiresAt: new Date(Date.now() + 12 * 3_600_000).toISOString(),
  idleExpiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
});
const PASSED = { Passed: 15, Failed: 0, Warning: 0, 'Not Assessed': 0 };
export const honeypot = (over: Partial<Honeypot> = {}): Honeypot => ({
  instanceId: 'cowrie-lab',
  name: 'Cowrie laboratory',
  honeypotType: 'cowrie',
  status: 'available',
  statusReason: 'assessed',
  statusAsOf: '2026-01-14T09:00:30.000Z',
  latestAssessment: {
    assessmentId: 'a1',
    startedAt: '2026-01-14T09:00:00.000Z',
    completedAt: '2026-01-14T09:00:30.000Z',
    state: 'completed',
    overallResult: 'Passed',
    counts: PASSED,
  },
  managementMode: 'managed',
  sourceId: 'cowrie-lab',
  connection: { host: 'cowrie', network: 'cowrie_lab' },
  expectedServices: [{ name: 'SSH', protocol: 'tcp', port: 2222 }],
  template: null,
  operation: null,
  ...over,
});
export const operation = (
  state: HoneypotOperation['state'],
  over: Partial<HoneypotOperation> = {},
): HoneypotOperation => ({
  operationId: 'o1',
  instanceId: 'cowrie-lab',
  action: 'stop',
  template: null,
  name: null,
  requestedAt: '2026-01-14T10:00:00.000Z',
  startedAt: state === 'pending' || state === 'expired' ? null : '2026-01-14T10:00:03.000Z',
  finishedAt: state === 'succeeded' || state === 'failed' ? '2026-01-14T10:00:20.000Z' : null,
  state,
  reason: state === 'failed' ? 'failed' : null,
  ...over,
});
export const templates = (used = 0): HoneypotTemplates => ({
  limit: 2,
  used,
  items: [
    {
      key: 'ssh-server',
      title: 'SSH server',
      description: 'Pretends to be a Linux server.',
      honeypotType: 'cowrie',
      services: [{ name: 'ssh', protocol: 'tcp', port: 2222 }],
    },
    {
      key: 'file-server',
      title: 'File server',
      description: 'Pretends to share files.',
      honeypotType: 'opencanary',
      services: [{ name: 'ftp', protocol: 'tcp', port: 2121 }],
    },
  ],
});
export const retention = (over: Partial<Retention> = {}): Retention => ({
  current: { revisionId: 'k1', keepDays: null, createdAt: '2026-01-01T00:00:00.000Z' },
  stored: 1200,
  protected: 40,
  options: [
    { keepDays: 30, events: 700 },
    { keepDays: 90, events: 1 },
    { keepDays: 180, events: 0 },
    { keepDays: 365, events: 0 },
  ],
  lastRun: null,
  ...over,
});
export const unassessed = (over: Partial<Honeypot> = {}): Honeypot =>
  honeypot({
    instanceId: 'opencanary-lab',
    name: 'OpenCanary laboratory',
    honeypotType: 'opencanary',
    status: 'unknown',
    statusReason: 'never_assessed',
    statusAsOf: null,
    latestAssessment: null,
    ...over,
  });
export const event = (over: Partial<EventSummary> = {}): EventSummary => ({
  eventId: E1,
  time: '2026-01-14T08:15:00.123000Z',
  receivedAt: '2026-01-14T08:15:01.000Z',
  instanceId: 'cowrie-lab',
  honeypotType: 'cowrie',
  eventType: 'cowrie.login.failed',
  category: 'authentication',
  service: 'ssh',
  sourceIp: '192.0.2.10',
  sourcePort: 40000,
  destinationPort: 2222,
  sessionId: 's1',
  message: 'login failed',
  testActivity: false,
  ...over,
});
export const details = (over: Partial<EventDetails> = {}): EventDetails => ({
  ...event(),
  occurredAt: '2026-01-14T08:15:00.123Z',
  originalTimestamp: null,
  destinationIp: null,
  attributes: {},
  alerts: [],
  ...over,
});
export const events = (items: EventSummary[], over: Partial<EventPage> = {}): EventPage => ({
  items,
  nextCursor: null,
  includesTestActivity: false,
  total: items.length,
  totalIsMinimum: false,
  ...over,
});
const LOGINS = { kind: 'count', unit: 'failed login', units: 'failed logins' } as const;
export const alert: Alert = {
  alertId: 'b1',
  severity: 'medium',
  detectedAt: '2026-01-14T08:15:04.000Z',
  observedFrom: '2026-01-14T08:15:00.000Z',
  observedTo: '2026-01-14T08:15:03.000Z',
  instanceId: 'cowrie-lab',
  honeypotType: 'cowrie',
  sourceIp: '192.0.2.10',
  description: 'Five failed sign-ins',
  includesTestActivity: false,
  matches: {
    count: 6,
    countIsMinimum: false,
    lastAt: '2026-01-14T08:15:20.000Z',
    offsetsMs: [0, 700, 1400, 2100, 3000, 20_000],
  },
  rule: {
    key: 'k',
    title: 'Repeated failed logins',
    category: 'Password attacks',
    ...LOGINS,
    revisionId: 'r',
    threshold: 5,
    windowSeconds: 60,
  },
};
export const evidence = (over: Partial<Evidence> = {}): Evidence => ({
  ...event(),
  username: 'root',
  password: '********',
  ...over,
});
export const alertDetails = (over: Partial<AlertDetails> = {}): AlertDetails => ({
  ...alert,
  rule: { ...alert.rule, explanation: 'Counts failed logins.', meaning: 'Often automated password guessing.' },
  evidence: [evidence()],
  ...over,
});
export const rule = (over: Partial<DetectionRule> = {}): DetectionRule => ({
  key: 'k',
  title: 'Repeated failed logins',
  category: 'Password attacks',
  severity: 'medium',
  ...LOGINS,
  acrossHoneypots: false,
  explanation: 'Counts failed logins.',
  meaning: 'Often automated password guessing.',
  alerts: 2,
  revisionId: 'r1',
  enabled: true,
  threshold: 5,
  windowSeconds: 60,
  createdAt: '2026-01-01T00:00:00.000Z',
  limits: { threshold: [2, 100], windowSeconds: [1, 86_400] },
  defaults: { enabled: true, threshold: 5, windowSeconds: 60 },
  ...over,
});
/** One matching command is always enough for it. */
export const commandRule = (over: Partial<DetectionRule> = {}): DetectionRule =>
  rule({
    key: 'download_command',
    title: 'Download command',
    category: 'Commands',
    severity: 'high',
    unit: 'download command',
    units: 'download commands',
    explanation: 'Finds downloads.',
    meaning: 'Often malware.',
    alerts: 0,
    revisionId: 'c1',
    threshold: 1,
    windowSeconds: 600,
    limits: { threshold: [1, 1], windowSeconds: [1, 86_400] },
    defaults: { enabled: true, threshold: 1, windowSeconds: 600 },
    ...over,
  });
export const check = (checkId: string, status: CheckStatus, over: Partial<Check> = {}): Check => ({
  checkId,
  category: 'health',
  status,
  title: `Check ${checkId}`,
  explanation: 'Is it running?',
  startedAt: '2026-01-14T09:00:00.000Z',
  endedAt: '2026-01-14T09:00:01.000Z',
  findings: [],
  evidence: {},
  recommendation: null,
  ...over,
});
export const assessment = (assessmentId: string, over: Partial<AssessmentSummary> = {}): AssessmentSummary => ({
  assessmentId,
  startedAt: '2026-01-14T09:00:00.000Z',
  completedAt: '2026-01-14T09:00:30.000Z',
  state: 'completed',
  overallResult: 'Passed',
  counts: PASSED,
  ...over,
});
export const past = (assessmentId: string, over: Partial<PastAssessment> = {}): PastAssessment => ({
  ...assessment(assessmentId),
  results: {},
  ...over,
});
export const report = (checks: Check[], over: Partial<Report> = {}): Report => ({
  ...assessment('a1'),
  counts: Object.fromEntries(
    (['Passed', 'Failed', 'Warning', 'Not Assessed'] as const).map((status) => [
      status,
      checks.filter((one) => one.status === status).length,
    ]),
  ) as Report['counts'],
  instanceId: 'cowrie-lab',
  instance: { instanceId: 'cowrie-lab', name: 'Cowrie laboratory', honeypotType: 'cowrie' },
  notAssessed: [],
  notes: [],
  checks,
  ...over,
});
export const requested = (
  state: AssessmentRequest['state'],
  over: Partial<AssessmentRequest> = {},
): AssessmentRequest => ({
  requestId: 'q1',
  instanceId: 'cowrie-lab',
  requestedAt: '2026-01-14T10:00:00.000Z',
  expiresAt: '2026-01-15T10:00:00.000Z',
  state,
  ...(state === 'pending' || state === 'expired'
    ? { assessmentId: null, startedAt: null }
    : { assessmentId: 'a2', startedAt: '2026-01-14T10:00:20.000Z' }),
  completedAt: state === 'completed' ? '2026-01-14T10:01:00.000Z' : null,
  overallResult: state === 'completed' ? 'Warning' : null,
  ...over,
});
export const overview = (honeypots: HoneypotStatus[], over: Partial<Overview> = {}): Overview => ({
  from: null,
  to: null,
  includesTestActivity: false,
  totals: { events: 42, uniqueSourceIps: 3, failedLogins: 30, honeypots: honeypots.length, alerts: 1 },
  activity: { bucket: 'day', points: [{ start: '2026-01-14T00:00:00Z', count: 42 }] },
  breakdown: {
    instances: [{ value: 'cowrie-lab', count: 42 }],
    categories: [],
    services: [
      { value: 'ssh', count: 40 },
      { value: null, count: 2 },
    ],
    eventTypes: [{ value: 'cowrie.login.failed', count: 42 }],
    sources: [{ value: '192.0.2.10', count: 42 }],
  },
  recentAlerts: [alert],
  honeypots,
  ...over,
});

const none = { events: 0, uniqueSourceIps: 0, failedLogins: 0, alerts: 0 };
export const week = (over: Partial<Week> = {}): Week => ({
  from: '2026-01-08T00:00:00.000Z',
  hours: [{ start: '2026-01-14T08:00:00Z', count: 42 }],
  days: Array.from({ length: 7 }, (_, index) => ({
    start: `2026-01-${String(8 + index).padStart(2, '0')}T00:00:00.000Z`,
    available: true,
    ...none,
    ...(index === 6 && { events: 42, uniqueSourceIps: 3, failedLogins: 30, alerts: 1 }),
  })),
  totals: { events: 42, uniqueSourceIps: 3, failedLogins: 30, alerts: 1 },
  previous: null,
  instances: [],
  ...over,
});
export const activity = (over: Partial<EventActivity> = {}): EventActivity => ({
  from: null,
  to: null,
  bucket: 'day',
  points: [],
  of: 0,
  ofIsMinimum: false,
  ...over,
});
export const source = (over: Partial<SourceActivity> = {}): SourceActivity => ({
  events: 6,
  failedLogins: 6,
  firstAt: '2026-01-14T08:15:00Z',
  lastAt: '2026-01-14T08:15:20Z',
  services: [{ value: 'ssh', count: 6 }],
  instances: [{ value: 'cowrie-lab', honeypotType: 'cowrie', count: 6 }],
  eventTypes: [{ value: 'cowrie.login.failed', count: 6 }],
  ...over,
});

export interface Reply {
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
  unreachable?: boolean;
}
export type Handler = Reply | ((call: { method: string; url: URL; headers: Headers; body: string }) => Reply);
/** Answers `METHOD /path` like the API. Anything not listed fails the request with a 404. */
export function serve(routes: Record<string, Handler>) {
  const calls: Array<{ key: string; url: URL; headers: Headers; body: string }> = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = new URL(input, 'http://127.0.0.1:3100'),
        method = init.method ?? 'GET',
        key = `${method} ${url.pathname.replace('/api/v1', '')}`,
        headers = new Headers(init.headers),
        body = String(init.body ?? '');
      calls.push({ key, url, headers, body });
      const handler = routes[key] ?? { status: 404, body: { error: 'not_found' } },
        reply = typeof handler === 'function' ? handler({ method, url, headers, body }) : handler;
      if (reply.unreachable) throw new TypeError('Failed to fetch');
      const status = reply.status ?? 200;
      return new Response(status === 204 ? null : JSON.stringify(reply.body ?? {}), { status, headers: reply.headers });
    }),
  );
  return { routes, calls };
}
export const signedIn = (routes: Record<string, Handler> = {}) =>
  serve({
    'GET /auth/session': () => ({ body: session() }),
    'GET /honeypots': { body: { items: [honeypot(), unassessed()], removed: [] } },
    'GET /honeypot-operations': { body: { items: [] } },
    'GET /honeypot-templates': { body: templates() },
    'GET /retention': { body: retention() },
    'GET /overview': { body: overview([honeypot(), unassessed()]) },
    'GET /event-filters': {
      body: { instances: ['cowrie-lab'], eventTypes: ['3000', 'cowrie.login.failed'], services: ['http', 'ssh'] },
    },
    'GET /overview/week': { body: week() },
    'GET /events': { body: events([]) },
    'GET /events/activity': { body: activity() },
    'GET /alerts': { body: { items: [], nextCursor: null, includesTestActivity: false, total: 0 } },
    'GET /alerts/b1/source': { body: source() },
    'GET /honeypots/cowrie-lab/assessments': { body: { items: [], nextBefore: null } },
    'GET /honeypots/cowrie-lab/assessments/latest': { body: { report: null } },
    'GET /honeypots/opencanary-lab/assessments/latest': { body: { report: null } },
    'GET /honeypots/cowrie-lab/assessment-requests/latest': { body: { request: null } },
    'GET /honeypots/opencanary-lab/assessment-requests/latest': { body: { request: null } },
    ...routes,
  });
export const EXPIRED: Reply = { status: 401, body: { error: 'unauthenticated' } };
export let shown: Location;
function Watch(): null {
  shown = useLocation();
  return null;
}
type Entry = string | Partial<Location>;
export const open = (...entries: Entry[]) =>
  render(
    <MemoryRouter initialEntries={entries.length ? entries : ['/']}>
      <Watch />
      <App />
    </MemoryRouter>,
  );
