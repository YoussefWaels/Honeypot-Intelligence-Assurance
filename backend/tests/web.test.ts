import type { Express } from 'express';
import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { labInstances } from '../src/modules/assurance/lab.js';
import { createReport } from '../src/modules/assurance/management.js';
import { AssuranceError, type CheckStatus } from '../src/modules/assurance/model.js';
import { hashPassword } from '../src/modules/auth/password.js';
import { csrfToken, type Session } from '../src/modules/auth/repository.js';
import { HoneypotError } from '../src/modules/honeypots/operations.js';
import { SignInLimiter } from '../src/modules/auth/sign-in-limiter.js';
import { SelectionTooLargeError } from '../src/modules/intelligence/correlation.js';
import { createWebApp } from '../src/modules/web/app.js';
import { webConfigSchema } from '../src/modules/web/config.js';
import { honeypotStatus } from '../src/modules/web/honeypots.js';
import { RULES } from '../src/modules/intelligence/rules.js';

const RULE = 'repeated_failed_authentication';
const HOST = '127.0.0.1:3100',
  ORIGIN = `http://${HOST}`,
  PASSWORD = 'synthetic-test-password';
const ID = '11111111-1111-4111-8111-111111111111',
  OTHER = '22222222-2222-4222-8222-222222222222',
  NOW = Date.parse('2026-12-22T12:00:00Z');
const lab = labInstances[0]!;
const report = (completedAt: string, container: CheckStatus = 'Passed', services: CheckStatus = 'Passed') =>
  createReport(
    {
      assessmentId: ID,
      instanceId: lab.instanceId,
      startedAt: completedAt,
      completedAt,
      state: 'completed',
      overallResult: 'Passed',
      checks: (
        [
          ['health.honeypot-container', container],
          ['health.expected-services', services],
        ] as const
      ).map(([checkId, status]) => ({
        checkId,
        category: 'health',
        status,
        startedAt: completedAt,
        endedAt: completedAt,
        evidence: { a: 1 },
        recommendation: null,
      })),
    },
    lab,
  );
const operation = {
  operationId: ID,
  instanceId: 'cowrie-lab',
  action: 'stop',
  template: null,
  name: null,
  requestedAt: '2026-12-22T11:00:00.000Z',
  startedAt: null,
  finishedAt: null,
  state: 'pending',
  reason: null,
};
const event = { eventId: ID, time: '2026-12-22T10:00:00.123456Z', message: '<script>alert(1)</script>' };

let passwordHash = '';
beforeAll(async () => {
  passwordHash = await hashPassword(PASSWORD);
});

function setup(role = 'administrator') {
  const active = new Map<string, Session>();
  let created = 0;
  const alert = {
    alertId: ID,
    sourceIp: '192.0.2.1',
    observedFrom: '2026-12-22T10:00:00.000000Z',
    observedTo: '2026-12-22T10:01:00.000000Z',
    rule: { key: RULE, threshold: 5, windowSeconds: 60 },
    evidence: [{ eventId: ID }, { eventId: OTHER }],
  };
  const exported = {
    eventId: ID,
    time: event.time,
    instanceId: 'cowrie-lab',
    service: 'ssh',
    eventType: 'cowrie.login.failed',
    sourceIp: '192.0.2.1',
    sourcePort: 4000,
    sessionId: 's1',
    username: '=1+1',
    password: '[masked]',
    commandOrPath: null,
    testActivity: false,
  };
  const settings = { key: RULE, revisionId: ID, enabled: true, threshold: 5, windowSeconds: 60, createdAt: 'x' };
  const services = {
    statistics: {
      statistics: vi.fn(async () => ({
        scope: 'exclude-known-test',
        total: '12',
        uniqueSourceIps: '2',
        breakdown: [
          { kind: 'services', value: 'ftp', extra: null, count: '3' },
          { kind: 'services', value: 'http', extra: null, count: '9' },
        ],
      })),
      activity: vi.fn(async () => [{ start: '2026-12-22T00:00:00Z', count: 12 }]),
    },
    events: {
      list: vi.fn(async () => ({ items: [event], next: { time: event.time, id: ID } })),
      count: vi.fn(async () => 12),
      activity: vi.fn(async () => [{ start: '2026-12-22T00:00:00Z', count: 12 }]),
      ids: vi.fn(async (): Promise<string[]> => [ID]),
      exported: vi.fn(async function* (): AsyncGenerator<object[]> {
        yield [exported];
      }),
      filterValues: vi.fn(async () => ({ instances: ['cowrie-lab'], eventTypes: ['3000'], services: ['http'] })),
      relation: vi.fn(async (id: string, by: string) =>
        id !== ID
          ? null
          : by === 'source'
            ? { sourceIp: '192.0.2.1' }
            : { session: { id: 'captured-session', instanceId: 'cowrie-lab' } },
      ),
      find: vi.fn(async (id: string) => (id === ID ? event : null)),
      findRaw: vi.fn(async (id: string) =>
        id === ID ? { eventId: ID, rawEvent: '{"password":"captured-value"}' } : null,
      ),
    },
    insights: {
      highlights: vi.fn(async () => ({ failedLogins: 4, sources: [{ value: '192.0.2.1', count: 8 }], services: [] })),
      source: vi.fn(async () => ({
        events: 3,
        failedLogins: 2,
        firstAt: '2026-12-22T10:00:00Z',
        lastAt: '2026-12-22T11:00:00Z',
        services: [],
        instances: [],
        eventTypes: [],
      })),
      week: vi.fn(async () => ({ from: '2026-12-16T00:00:00Z', hours: [], days: [], previous: null, instances: [] })),
      checkResults: vi.fn(async () => ({ [ID]: { 'health.honeypot-container': 'Passed' } })),
    },
    reports: {
      create: vi.fn(async ({ from, to }: { from: string; to: string }) => ({ from, to, totals: { events: 0 } })),
    },
    alerts: {
      bursts: vi.fn(async (): Promise<Record<string, object>> => ({})),
      list: vi.fn(async () => ({ items: [], next: null })),
      forEvent: vi.fn(async () => [{ alertId: OTHER }]),
      count: vi.fn(async () => 0),
      byRule: vi.fn(async () => [{ key: RULE, title: 'x', severity: 'medium', count: 3 }]),
      find: vi.fn(async (id: string) => (id === ID ? alert : null)),
    },
    correlation: {
      correlate: vi.fn(async () => ({
        scope: 'all',
        correlations: [1, 2, 3].map((n) => ({
          sourceIp: `192.0.2.${n}`,
          evidence: Array.from({ length: 150 }, () => ({})),
        })),
      })),
    },
    settings: {
      current: vi.fn(async () => RULES.map(({ key }) => ({ ...settings, key }))),
      history: vi.fn(async (_key: string) => [settings]),
      update: vi.fn(async (key: string, base: string) =>
        base === ID ? { ...settings, key, revisionId: OTHER } : null,
      ),
    },
    assurance: {
      listInstances: vi.fn(async () => [...labInstances]),
      requestAssessment: vi.fn(async (id: string) => {
        if (id !== lab.instanceId) throw new AssuranceError('Instance is not registered', 'not_found');
        return { requestId: OTHER, instanceId: id, state: 'pending' };
      }),
      getLatestRequest: vi.fn(async (): Promise<object | null> => ({ requestId: OTHER, state: 'pending' })),
      getRequest: vi.fn(async () => ({ requestId: OTHER, state: 'pending' })),
      getReport: vi.fn(async () => report('2026-12-22T11:00:00.000Z')),
      getLatestReport: vi.fn(async (id: string) => (id === lab.instanceId ? report('2026-12-22T11:00:00.000Z') : null)),
      listHistory: vi.fn(async () => [{ assessmentId: ID }, { assessmentId: OTHER }]),
      compare: vi.fn(async (a: string, b: string) => {
        if (a === b) throw new AssuranceError('x', 'conflict');
        return { instanceId: lab.instanceId, checks: [] };
      }),
    },
    operations: {
      list: vi.fn(async () => [operation]),
      registered: vi.fn(async () => [
        {
          instanceId: 'cowrie-lab',
          template: null,
          removedAt: null,
          last: null,
          latest: null,
          name: lab.name,
          honeypotType: 'cowrie',
        },
        {
          instanceId: 'opencanary-lab',
          template: null,
          removedAt: null,
          last: {
            ...operation,
            instanceId: 'opencanary-lab',
            action: 'stop',
            state: 'succeeded',
            finishedAt: '2026-12-22T10:00:00.000Z',
          },
          latest: null,
          name: 'OpenCanary laboratory',
          honeypotType: 'opencanary',
        },
        {
          instanceId: 'file-server-0001',
          template: 'file-server',
          removedAt: '2026-12-22T09:00:00.000Z',
          last: null,
          latest: null,
          name: 'Old files',
          honeypotType: 'opencanary',
        },
      ]),
      create: vi.fn(async (_template: string, name: string) => {
        if (name === 'Taken') throw new HoneypotError('name_in_use');
        return { ...operation, action: 'create' };
      }),
      request: vi.fn(async (instanceId: string, action: string) => {
        if (instanceId === 'unknown') throw new HoneypotError('not_found');
        if (action === 'restart') throw new HoneypotError('operation_in_progress');
        return { ...operation, action };
      }),
    },
    retention: {
      current: vi.fn(async () => ({ revisionId: ID, keepDays: null, createdAt: 'x' })),
      preview: vi.fn(async () => ({ stored: 100, protected: 4, options: [{ keepDays: 30, events: 60 }] })),
      lastRun: vi.fn(async () => null),
      update: vi.fn(async (base: string, keepDays: number | null) =>
        base === ID ? { revisionId: OTHER, keepDays, createdAt: 'y' } : null,
      ),
    },
  };
  const log = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
  const user = { userId: OTHER, username: 'tester', role };
  const sessions = {
    create: vi.fn(async () => {
      const token = String(created++).padEnd(43, 't');
      active.set(token, { user, expiresAt: 'later', idleExpiresAt: 'soon' });
      return token;
    }),
    use: vi.fn(async (token: string) => active.get(token) ?? null),
    peek: vi.fn(async (token: string) => active.get(token) ?? null),
    end: vi.fn(async (token: string) => {
      active.delete(token);
    }),
  };
  const app = createWebApp({
    services: services as never,
    users: { findForSignIn: vi.fn(async (name: string) => (name === 'tester' ? { ...user, passwordHash } : null)) },
    sessions,
    limiter: new SignInLimiter(),
    origins: [ORIGIN, 'http://localhost:3100'],
    ready: async () => true,
    log,
    now: () => NOW,
  });
  return { app, services, log, active, sessions };
}
type Client = { cookie: string; csrf: string };
const post = (app: Express, path: string) => request(app).post(path).set('Host', HOST);
const signIn = (app: Express, body: object = { username: 'tester', password: PASSWORD }) =>
  post(app, '/api/v1/auth/sign-in').send(body);
async function client(app: Express): Promise<Client> {
  const response = await signIn(app).expect(200);
  return { cookie: response.headers['set-cookie']![0]!.split(';')[0]!, csrf: response.body.csrfToken as string };
}
const get = (app: Express, path: string, c?: Client) => {
  const r = request(app).get(path).set('Host', HOST);
  return c ? r.set('Cookie', c.cookie) : r;
};

describe('sign-in and sign-out', () => {
  it('sets a protected cookie and never returns the token or hash', async () => {
    const { app, log } = setup();
    const response = await signIn(app, { username: 'Tester', password: PASSWORD }).expect(200);
    const cookie = response.headers['set-cookie']![0]!;
    for (const attribute of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/api']) expect(cookie).toContain(attribute);
    const token = cookie.split(';')[0]!.split('=')[1]!;
    expect(response.text).not.toContain(token);
    expect(response.text).not.toContain('argon2');
    expect(response.body).toMatchObject({
      user: { username: 'tester', role: 'administrator' },
      csrfToken: csrfToken(token),
    });
    expect(JSON.stringify(log.info.mock.calls)).not.toContain(token);
  });
  it('gives one answer for a wrong password and an unknown user, and logs neither', async () => {
    const { app, log } = setup();
    const wrong = await signIn(app, { username: 'tester', password: 'wrong-value-1' }).expect(401),
      unknown = await signIn(app, { username: 'nobody-here', password: 'wrong-value-2' }).expect(401);
    expect(wrong.body).toEqual({ error: 'invalid_credentials' });
    expect(unknown.body).toEqual(wrong.body);
    expect(wrong.headers['set-cookie']).toBeUndefined();
    expect(JSON.stringify([log.info.mock.calls, log.warn.mock.calls])).not.toMatch(/wrong-value|nobody-here|tester/);
  });
  it('ends the session on the server when signing out', async () => {
    const { app } = setup(),
      c = await client(app);
    expect((await get(app, '/api/v1/auth/session', c).expect(200)).body.csrfToken).toBe(c.csrf);
    const response = await post(app, '/api/v1/auth/sign-out')
      .set('Cookie', c.cookie)
      .set('X-CSRF-Token', c.csrf)
      .expect(204);
    expect(response.headers['set-cookie']![0]).toMatch(/hia_session=;.*1970/);
    await get(app, '/api/v1/auth/session', c).expect(401, { error: 'unauthenticated' });
  });
  it('replaces an existing session instead of keeping a planted one', async () => {
    const { app, active } = setup(),
      first = await client(app);
    const response = await signIn(app).set('Cookie', first.cookie).expect(200);
    expect(response.headers['set-cookie']![0]).not.toContain(first.cookie);
    expect(active.size).toBe(1);
  });
  it('limits failed attempts, even in parallel, and says when to retry', async () => {
    const { app } = setup();
    const results = await Promise.all(
      Array.from({ length: 9 }, () => signIn(app, { username: 'tester', password: 'wrong' })),
    );
    expect(results.map((r) => r.status).sort()).toEqual([401, 401, 401, 401, 401, 429, 429, 429, 429]);
    const refused = await signIn(app).expect(429, { error: 'too_many_attempts' });
    expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);
  });
  it('rejects malformed sign-ins without repeating them', async () => {
    const { app } = setup();
    for (const body of [
      {},
      { username: 'tester' },
      { username: 1, password: 'x' },
      { username: 'tester', password: 'x', role: 'administrator' },
      { username: 'tester', password: 'z'.repeat(1025) },
    ]) {
      const response = await signIn(app, body).expect(400);
      expect(response.text).not.toContain('zzz');
    }
    await post(app, '/api/v1/auth/sign-in').type('form').send('username=tester&password=x').expect(415);
    await post(app, '/api/v1/auth/sign-in').type('json').send('{bad').expect(400);
    await signIn(app, { username: 'tester', password: 'z'.repeat(5000) }).expect(413);
  });
});

const protectedRoutes: Array<[method: 'get' | 'put' | 'post' | 'delete', path: string]> = [
  ['get', '/auth/session'],
  ['post', '/auth/sign-out'],
  ['get', '/overview'],
  ['get', '/overview/week'],
  ['get', '/events'],
  ['get', '/events/activity'],
  ['post', '/events/export'],
  ['get', `/alerts/${ID}/source`],
  ['get', '/source-activity?sourceIp=192.0.2.1'],
  ['get', '/report?from=2026-12-21T00:00:00Z'],
  ['get', '/event-filters'],
  ['get', `/events/${ID}`],
  ['get', `/events/${ID}/raw`],
  ['get', '/alerts'],
  ['get', `/alerts/${ID}`],
  ['get', `/alerts/${ID}/correlations`],
  ['get', '/correlations?from=2026-12-21T00:00:00Z&to=2026-12-22T00:00:00Z'],
  ['get', '/detection-rules'],
  ['get', `/detection-rules/${RULE}/revisions`],
  ['put', `/detection-rules/${RULE}`],
  ['get', '/honeypots'],
  ['get', '/honeypots/cowrie-lab'],
  ['post', '/honeypots/cowrie-lab/assessment-requests'],
  ['get', '/honeypots/cowrie-lab/assessment-requests/latest'],
  ['get', `/assessment-requests/${ID}`],
  ['get', '/honeypots/cowrie-lab/assessments'],
  ['get', '/honeypots/cowrie-lab/assessments/latest'],
  ['get', `/assessments/${ID}`],
  ['get', `/assessments/comparison?first=${ID}&second=${OTHER}`],
  ['post', '/honeypots'],
  ['post', '/honeypots/cowrie-lab/operations'],
  ['get', '/honeypot-templates'],
  ['get', '/honeypot-operations'],
  ['get', '/retention'],
  ['put', '/retention'],
  ['get', '/does-not-exist'],
  ['delete', '/events'],
];
describe('protected operations', () => {
  it('covers every registered route', async () => {
    const source = await import('node:fs').then((fs) =>
      fs.readFileSync(new URL('../src/modules/web/routes.ts', import.meta.url), 'utf8'),
    );
    const declared = [...source.matchAll(/router\.(get|put|post|delete|patch)\('([^']+)'/g)].map(
      (m) => `${m[1]} ${m[2]}`,
    );
    const tested = protectedRoutes.map(([method, path]) => `${method} ${path.split('?')[0]!}`);
    expect(declared.length).toBeGreaterThan(15);
    for (const route of declared)
      expect(
        tested.some((t) => new RegExp(`^${route.replace(/:(id|key)/g, '[^/]+')}$`).test(t)),
        route,
      ).toBe(true);
  });
  it.each(protectedRoutes)('rejects %s %s without a valid session or role', async (method, path) => {
    const { app, services, active } = setup();
    for (const cookie of ['', 'hia_session=forged', `hia_session=${'x'.repeat(43)}`])
      await request(app)
        [method](`/api/v1${path}`)
        .set('Host', HOST)
        .set('Cookie', cookie)
        .expect(401, { error: 'unauthenticated' });
    const c = await client(app);
    active.clear(); // Expired or ended.
    await request(app)
      [method](`/api/v1${path}`)
      .set('Host', HOST)
      .set('Cookie', c.cookie)
      .set('X-CSRF-Token', c.csrf)
      .expect(401);
    const viewer = setup('viewer'),
      v = await client(viewer.app);
    await request(viewer.app)
      [method](`/api/v1${path}`)
      .set('Host', HOST)
      .set('Cookie', v.cookie)
      .set('X-CSRF-Token', v.csrf)
      .expect(403, { error: 'forbidden' });
    for (const service of [services, viewer.services])
      for (const group of Object.values(service))
        for (const operation of Object.values(group)) expect(operation).not.toHaveBeenCalled();
  });
  it.each(protectedRoutes.filter(([method]) => method !== 'get'))(
    "requires the session's CSRF token for %s %s",
    async (method, path) => {
      const { app, services } = setup(),
        c = await client(app),
        another = await client(app);
      for (const token of [undefined, '', 'wrong', another.csrf]) {
        const call = request(app)[method](`/api/v1${path}`).set('Host', HOST).set('Cookie', c.cookie);
        await (token === undefined ? call : call.set('X-CSRF-Token', token)).expect(403, {
          error: 'invalid_csrf_token',
        });
      }
      expect(services.settings.update).not.toHaveBeenCalled();
      expect(services.events.ids).not.toHaveBeenCalled();
      for (const change of [
        services.assurance.requestAssessment,
        services.operations.create,
        services.operations.request,
        services.retention.update,
      ])
        expect(change).not.toHaveBeenCalled();
    },
  );
  it('refuses other origins and host names', async () => {
    const { app } = setup(),
      c = await client(app);
    await signIn(app).set('Origin', 'http://evil.example').expect(403, { error: 'forbidden_origin' });
    await signIn(app).set('Origin', 'null').expect(403);
    await signIn(app).set('Sec-Fetch-Site', 'cross-site').expect(403);
    await signIn(app).set('Origin', ORIGIN).expect(200);
    await request(app).get('/api/v1/overview').set('Host', 'evil.example:3100').set('Cookie', c.cookie).expect(421);
    const response = await get(app, '/api/v1/overview', c).set('Origin', 'http://evil.example');
    expect(response.headers['access-control-allow-origin']).toBeUndefined();
  });
});

describe('responses', () => {
  it('returns every resource to an administrator with safe headers', async () => {
    const { app } = setup(),
      c = await client(app);
    for (const [method, path] of protectedRoutes.filter(([m, p]) => m === 'get' && p !== '/does-not-exist')) {
      const response = await request(app)
        [method](`/api/v1${path}`)
        .set('Host', HOST)
        .set('Cookie', c.cookie)
        .expect(200);
      expect(response.headers).toMatchObject({
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'content-type': 'application/json; charset=utf-8',
        'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
      });
    }
    await get(app, '/api/v1/does-not-exist', c).expect(404, { error: 'not_found' });
    for (const path of [
      `/events/${OTHER}`,
      `/events/${OTHER}/raw`,
      `/alerts/${OTHER}`,
      `/alerts/${OTHER}/correlations`,
      '/honeypots/unknown',
    ])
      await get(app, `/api/v1${path}`, c).expect(404);
  });
  it('escapes markup in captured text, and keeps its value', async () => {
    const { app } = setup(),
      c = await client(app),
      response = await get(app, '/api/v1/events', c).expect(200);
    expect(response.text).not.toContain('<script>');
    expect(response.body.items[0].message).toBe('<script>alert(1)</script>');
  });
  it('shows operational data unless test activity is requested', async () => {
    const { app, services } = setup(),
      c = await client(app);
    for (const [query, scope, included] of [
      ['', 'exclude-known-test', false],
      ['?includeTestActivity=true', 'all', true],
    ] as const) {
      expect((await get(app, `/api/v1/events${query}`, c).expect(200)).body.includesTestActivity).toBe(included);
      expect(services.events.list).toHaveBeenLastCalledWith(
        expect.objectContaining({ filters: expect.objectContaining({ scope }) }),
      );
      await get(app, `/api/v1/overview${query}`, c).expect(200);
      expect(services.statistics.statistics).toHaveBeenLastCalledWith(expect.objectContaining({ scope }));
      expect(services.alerts.count).toHaveBeenLastCalledWith(
        expect.objectContaining({ includeTestActivity: included }),
      );
    }
  });
  it('summarizes the overview and picks hourly points for short periods', async () => {
    const { app, services } = setup(),
      c = await client(app);
    const { body } = await get(app, '/api/v1/overview?from=2026-12-21T00:00:00Z', c).expect(200);
    expect(body).toMatchObject({
      totals: { events: 12, uniqueSourceIps: 2, honeypots: 2, alerts: 0 },
      activity: { bucket: 'hour' },
      breakdown: {
        services: [
          { value: 'http', count: 9 },
          { value: 'ftp', count: 3 },
        ],
      },
    });
    expect(body.honeypots.map((h: { status: string; statusReason: string }) => [h.status, h.statusReason])).toEqual([
      ['available', 'assessed'],
      ['stopped', 'operation'],
    ]);
    await get(app, '/api/v1/overview', c).expect(200);
    expect(services.statistics.activity).toHaveBeenLastCalledWith(expect.anything(), 'day', 'UTC');
    await get(app, '/api/v1/overview?timeZone=Asia/Kolkata', c).expect(200);
    expect(services.statistics.activity).toHaveBeenLastCalledWith(expect.anything(), 'day', 'Asia/Kolkata');
    expect(body).toMatchObject({
      totals: { failedLogins: 4 },
      breakdown: { sources: [{ value: '192.0.2.1', count: 8 }] },
    });
  });
  it('passes filters and pages on', async () => {
    const { app, services } = setup(),
      c = await client(app);
    const first = await get(
      app,
      '/api/v1/events?sourceIp=192.0.2.1&sourceIp=2001:db8::1&instanceId=cowrie-lab&eventType=3000&service=http&limit=1&order=oldest&from=2026-12-21T00:00:00Z',
      c,
    ).expect(200);
    expect(services.events.list).toHaveBeenLastCalledWith({
      filters: expect.objectContaining({
        sourceIps: ['192.0.2.1', '2001:db8::1'],
        instanceIds: ['cowrie-lab'],
        services: ['http'],
        from: '2026-12-21T00:00:00Z',
      }),
      eventTypes: ['3000'],
      related: undefined,
      limit: 1,
      after: undefined,
      order: 'oldest',
    });
    expect(first.body).toMatchObject({ total: 12, totalIsMinimum: false });
    await get(app, `/api/v1/events?cursor=${first.body.nextCursor}`, c).expect(200);
    expect(services.events.list).toHaveBeenLastCalledWith(
      expect.objectContaining({ after: { time: event.time, id: ID }, limit: 50 }),
    );
    expect((await get(app, '/api/v1/honeypots/cowrie-lab/assessments?limit=2', c).expect(200)).body.nextBefore).toBe(
      OTHER,
    );
    expect(
      (await get(app, '/api/v1/honeypots/cowrie-lab/assessments?limit=3', c).expect(200)).body.nextBefore,
    ).toBeNull();
    const groups = (await get(app, `/api/v1/alerts/${ID}/correlations?limit=2`, c).expect(200)).body;
    expect(groups).toMatchObject({
      total: 3,
      nextOffset: 2,
      from: '2026-12-22T09:00:00.000Z',
      to: '2026-12-22T11:01:00.000Z',
    });
    expect(groups.items[0]).toMatchObject({ evidenceTruncated: true });
    expect(groups.items[0].evidence).toHaveLength(100);
  });
  it.each([
    '/events?limit=0',
    '/events?limit=101',
    '/events?limit=1e2',
    '/events?limit=5&limit=6',
    '/events?sourceIp=1.2.3',
    '/events?sourceIp=fe80::1%25eth0',
    '/events?from=yesterday',
    '/events?from=2026-12-22T00:00:00Z&to=2026-12-21T00:00:00Z',
    '/events?from=0000-01-01T00:00:00Z',
    '/events?eventType=%00',
    '/events?category=nope',
    '/events?cursor=bm9wZQ',
    '/events?order=sideways',
    '/events?unknown=1',
    `/events?relatedTo=${ID}`,
    '/events?relation=session',
    `/events?relatedTo=${ID}&relation=user`,
    '/events?relatedTo=x&relation=source',
    '/event-filters?x=1',
    '/events?includeTestActivity=yes',
    "/events/1'%20OR%201=1",
    '/events/%ZZ',
    `/events/${ID}?x=1`,
    '/overview?limit=1',
    "/overview?timeZone=x'y",
    '/overview/week?timeZone=',
    '/overview/week?from=2026-12-21T00:00:00Z',
    '/events/activity?limit=5',
    `/events/activity?relatedTo=${ID}`,
    `/alerts/${ID}/source?x=1`,
    '/source-activity',
    '/source-activity?sourceIp=1.2.3',
    '/source-activity?sourceIp=192.0.2.1&sourceIp=192.0.2.2',
    '/source-activity?sourceIp=192.0.2.1&limit=5',
    '/report',
    '/report?from=2026-12-23T00:00:00Z',
    '/report?from=2025-01-01T00:00:00Z&to=2026-12-01T00:00:00Z',
    '/report?from=2025-01-01T00:00:00Z',
    '/alerts?limit=-1',
    '/alerts?severity=critical',
    '/alerts?rule=unknown_rule',
    '/detection-rules?enabled=true',
    '/detection-rules/repeated_failed_authentication/revisions?limit=5',
    '/honeypots/cowrie-lab/assessment-requests/latest?x=1',
    '/alerts/abc',
    '/correlations',
    '/correlations?from=2026-10-01T00:00:00Z&to=2026-12-01T00:00:00Z',
    '/honeypots/cowrie-lab/assessments?before=x',
    '/assessments/abc',
    `/assessments/comparison?first=${ID}`,
    '/assessment-requests/1',
  ])('rejects %s', async (path) => {
    const { app } = setup(),
      c = await client(app);
    const response = await get(app, `/api/v1${path}`, c).expect(400);
    expect(response.body.error).toBe('invalid_request');
  });
  it('finds related events from an event ID, and never returns the shared value', async () => {
    const { app, services } = setup(),
      c = await client(app);
    const { text } = await get(app, `/api/v1/events?relatedTo=${ID}&relation=session&service=ssh`, c).expect(200);
    const search = {
      related: { session: { id: 'captured-session', instanceId: 'cowrie-lab' } },
      filters: expect.objectContaining({ services: ['ssh'] }),
    };
    expect(services.events.list).toHaveBeenLastCalledWith(expect.objectContaining(search));
    expect(services.events.count).toHaveBeenLastCalledWith(expect.objectContaining(search));
    expect(text).not.toContain('captured-session');
    await get(app, `/api/v1/events?relatedTo=${OTHER}&relation=source`, c).expect(404);
  });
  it('names the alerts of an event, and says when a total is only a minimum', async () => {
    const { app, services } = setup(),
      c = await client(app);
    expect((await get(app, `/api/v1/events/${ID}`, c).expect(200)).body.alerts).toEqual([{ alertId: OTHER }]);
    expect((await get(app, '/api/v1/event-filters', c).expect(200)).body.eventTypes).toEqual(['3000']);
    services.events.count.mockResolvedValueOnce(100_000);
    expect((await get(app, '/api/v1/events', c).expect(200)).body.totalIsMinimum).toBe(true);
  });
  it('filters alerts by severity and counts them with the same filters', async () => {
    const { app, services } = setup(),
      c = await client(app),
      filter = expect.objectContaining({
        severities: ['medium'],
        instanceIds: ['cowrie-lab'],
        sourceIps: ['192.0.2.1'],
      });
    services.alerts.count.mockResolvedValueOnce(31);
    expect(
      (await get(app, '/api/v1/alerts?severity=medium&instanceId=cowrie-lab&sourceIp=192.0.2.1&limit=5', c).expect(200))
        .body.total,
    ).toBe(31);
    expect(services.alerts.list).toHaveBeenLastCalledWith(filter, 5, undefined);
    expect(services.alerts.count).toHaveBeenLastCalledWith(filter);
  });
  it('does not extend the session for a request that a page repeats by itself', async () => {
    const { app, sessions, active } = setup(),
      c = await client(app),
      path = '/api/v1/honeypots/cowrie-lab/assessment-requests/latest';
    sessions.use.mockClear();
    expect((await get(app, path, c).set('X-Background', '1').expect(200)).body.request.state).toBe('pending');
    expect(sessions.use).not.toHaveBeenCalled();
    // A change always counts as activity, and still needs its token.
    await post(app, '/api/v1/honeypots/cowrie-lab/assessment-requests')
      .set('Cookie', c.cookie)
      .set('X-Background', '1')
      .expect(403);
    expect(sessions.use).toHaveBeenCalledOnce();
    active.clear();
    await get(app, path, c).set('X-Background', '1').expect(401, { error: 'unauthenticated' });
  });
  it('logs who opened a raw event, without its content', async () => {
    const { app, log } = setup(),
      c = await client(app);
    const { body } = await get(app, `/api/v1/events/${ID}/raw`, c).expect(200);
    expect(body).toMatchObject({
      rawEvent: '{"password":"captured-value"}',
      warning: expect.stringContaining('Unmasked'),
    });
    expect(log.info).toHaveBeenLastCalledWith({ userId: OTHER, eventId: ID }, 'raw event viewed');
    expect(JSON.stringify(log.info.mock.calls)).not.toContain('captured-value');
  });
  it('uses the failed logins of each alert, and says when only the evidence is known', async () => {
    const { app, services } = setup(),
      c = await client(app),
      burst = { count: 31, countIsMinimum: false, lastAt: 'x', offsetsMs: [0, 10] };
    expect((await get(app, `/api/v1/alerts/${ID}`, c).expect(200)).body.matches).toEqual({
      count: 5,
      countIsMinimum: true,
      lastAt: '2026-12-22T10:01:00.000000Z',
      offsetsMs: [],
    });
    services.alerts.bursts.mockResolvedValueOnce({ [ID]: burst });
    expect((await get(app, `/api/v1/alerts/${ID}`, c).expect(200)).body.matches).toEqual(burst);
  });
  it('adds the user name and the masked password to the evidence', async () => {
    const { app } = setup(),
      c = await client(app);
    expect((await get(app, `/api/v1/alerts/${ID}`, c).expect(200)).body.evidence).toEqual([
      { eventId: ID, username: '=1+1', password: '[masked]' },
      { eventId: OTHER, username: null, password: null },
    ]);
  });
  it('gives the check results of each assessment in the history', async () => {
    const { app } = setup(),
      c = await client(app);
    expect(
      (await get(app, '/api/v1/honeypots/cowrie-lab/assessments', c).expect(200)).body.items.map(
        (item: { results: object }) => item.results,
      ),
    ).toEqual([{ 'health.honeypot-container': 'Passed' }, {}]);
  });
  it('picks hours or days for the activity of a search, with the filters of the list', async () => {
    const { app, services } = setup(),
      c = await client(app);
    services.events.count.mockResolvedValueOnce(40);
    expect(
      (
        await get(app, '/api/v1/events/activity?from=2026-12-16T00:00:00Z&service=ssh&timeZone=Africa/Cairo', c).expect(
          200,
        )
      ).body,
    ).toMatchObject({ bucket: 'hour', of: 40, ofIsMinimum: false });
    expect(services.events.activity).toHaveBeenLastCalledWith(
      expect.objectContaining({ filters: expect.objectContaining({ services: ['ssh'] }) }),
      'hour',
      'Africa/Cairo',
    );
    expect((await get(app, '/api/v1/events/activity', c).expect(200)).body.bucket).toBe('day');
  });
  it('creates a report up to now when no end is given', async () => {
    const { app, services } = setup(),
      c = await client(app);
    expect((await get(app, '/api/v1/report?from=2026-12-21T00:00:00Z', c).expect(200)).body).toMatchObject({
      generatedAt: '2026-12-22T12:00:00.000Z',
      to: '2026-12-22T12:00:00.000Z',
      alertLimit: 100,
    });
    expect(services.reports.create).toHaveBeenLastCalledWith({
      from: '2026-12-21T00:00:00Z',
      to: '2026-12-22T12:00:00.000Z',
      includeTestActivity: false,
    });
  });
  it('hides the details of unexpected errors', async () => {
    const { app, services, log } = setup(),
      c = await client(app);
    services.events.list.mockRejectedValueOnce(
      Object.assign(new Error('password=synthetic at db-host'), { code: '57014' }),
    );
    await get(app, '/api/v1/events', c).expect(500, { error: 'internal_error' });
    expect(JSON.stringify(log.error.mock.calls)).not.toContain('synthetic');
    services.events.list.mockRejectedValueOnce(Object.assign(new Error('x'), { code: '22008' }));
    await get(app, '/api/v1/events', c).expect(400);
    services.correlation.correlate.mockRejectedValueOnce(new SelectionTooLargeError('x'));
    await get(app, `/api/v1/alerts/${ID}/correlations`, c).expect(422, { error: 'selection_too_large' });
  });
  it('reports liveness and readiness without details', async () => {
    const { app } = setup();
    await request(app).get('/health').expect(200, { status: 'ok' });
    await request(app).get('/ready').expect(200, { status: 'ready' });
  });
});

describe('changes', () => {
  const change = (app: Express, c: Client, method: 'put' | 'post', path: string) =>
    request(app)
      [method](`/api/v1${path}`)
      .set('Host', HOST)
      .set('Origin', ORIGIN)
      .set('Cookie', c.cookie)
      .set('X-CSRF-Token', c.csrf);
  it('lists every rule with its texts, limits, settings and number of alerts', async () => {
    const { app } = setup(),
      c = await client(app),
      { items } = (await get(app, '/api/v1/detection-rules', c).expect(200)).body as {
        items: Array<Record<string, unknown>>;
      };
    expect(items.map(({ key }) => key)).toEqual(RULES.map(({ key }) => key));
    expect(items[0]).toMatchObject({
      key: RULE,
      severity: 'medium',
      kind: 'count',
      enabled: true,
      threshold: 5,
      windowSeconds: 60,
      revisionId: ID,
      alerts: 3,
      limits: { threshold: [2, 100], windowSeconds: [1, 86_400] },
      defaults: { threshold: 5, windowSeconds: 60 },
    });
    expect(items[1]).toMatchObject({ alerts: 0 });
    expect(JSON.stringify(items)).not.toContain('match');
  });
  it('updates a rule only from the current revision and within its own limits', async () => {
    const { app, services, log } = setup(),
      c = await client(app),
      values = { enabled: false, threshold: 6, windowSeconds: 90 },
      path = `/detection-rules/${RULE}`;
    expect(
      (
        await change(app, c, 'put', path)
          .send({ baseRevisionId: ID, ...values })
          .expect(200)
      ).body.revisionId,
    ).toBe(OTHER);
    expect(services.settings.update).toHaveBeenLastCalledWith(RULE, ID, values);
    expect(log.info).toHaveBeenLastCalledWith(
      { userId: OTHER, rule: RULE, revisionId: OTHER, enabled: 'true' },
      'detection rule changed',
    );
    await change(app, c, 'put', path)
      .send({ baseRevisionId: OTHER, ...values })
      .expect(409, { error: 'settings_changed' });
    services.settings.update.mockClear();
    for (const bad of [
      { threshold: 1 },
      { threshold: 101 },
      { threshold: 5.5 },
      { windowSeconds: 0 },
      { enabled: 'yes' },
      { extra: 1 },
    ])
      await change(app, c, 'put', path)
        .send({ baseRevisionId: ID, ...values, ...bad })
        .expect(400);
    // One matching command is always enough, so this number is fixed.
    await change(app, c, 'put', '/detection-rules/download_command')
      .send({ baseRevisionId: ID, ...values, threshold: 2 })
      .expect(400);
    for (const unknown of ['unknown_rule', '__proto__', 'constructor'])
      await change(app, c, 'put', `/detection-rules/${unknown}`)
        .send({ baseRevisionId: ID, ...values })
        .expect(404);
    expect(services.settings.update).not.toHaveBeenCalled();
    await change(app, c, 'put', '/detection-rules/download_command')
      .send({ baseRevisionId: ID, ...values, threshold: 1 })
      .expect(200);
  });
  it('says when the settings history is cut', async () => {
    const { app, services } = setup(),
      c = await client(app),
      [one] = await services.settings.history(RULE);
    expect((await get(app, `/api/v1/detection-rules/${RULE}/revisions`, c).expect(200)).body).toEqual({
      items: [one],
      truncated: false,
    });
    services.settings.history.mockResolvedValueOnce(Array.from({ length: 50 }, () => one!));
    expect((await get(app, `/api/v1/detection-rules/${RULE}/revisions`, c).expect(200)).body.truncated).toBe(false);
    services.settings.history.mockResolvedValueOnce(Array.from({ length: 51 }, () => one!));
    const { items, truncated } = (await get(app, `/api/v1/detection-rules/${RULE}/revisions`, c).expect(200)).body;
    expect([items.length, truncated]).toEqual([50, true]);
  });
  it('exports the matching events as a file, and logs only the row count', async () => {
    const { app, services, log } = setup(),
      c = await client(app);
    const response = await change(app, c, 'post', '/events/export')
      .send({ sourceIp: ['192.0.2.1'], eventType: ['3000'], order: 'oldest' })
      .expect(200);
    expect(response.headers).toMatchObject({
      'content-type': 'text/csv; charset=utf-8',
      'content-disposition': 'attachment; filename="hia-events-20261222T120000Z.csv"',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    });
    expect(response.text).toBe(
      '\ufefftime_utc,instance_id,service,event_type,source_ip,source_port,session_id,username,password,command_or_path,test_activity\r\n"2026-12-22T10:00:00.123456Z","cowrie-lab","ssh","cowrie.login.failed","192.0.2.1",4000,"s1","\'=1+1","[masked]","",false\r\n',
    );
    expect(services.events.ids).toHaveBeenLastCalledWith({
      filters: expect.objectContaining({ sourceIps: ['192.0.2.1'], scope: 'exclude-known-test' }),
      eventTypes: ['3000'],
      related: undefined,
      order: 'oldest',
      limit: 10_001,
    });
    expect(log.info).toHaveBeenLastCalledWith({ userId: OTHER, rows: '1' }, 'events exported');
    expect(JSON.stringify(log.info.mock.calls)).not.toContain('192.0.2.1');
  });
  it('refuses an export that is empty, too large, malformed or already running', async () => {
    const { app, services } = setup(),
      c = await client(app),
      run = () => change(app, c, 'post', '/events/export');
    services.events.ids.mockResolvedValueOnce([]);
    await run().send({}).expect(422, { error: 'nothing_to_export' });
    services.events.ids.mockResolvedValueOnce(Array.from({ length: 10_001 }, () => ID));
    await run().send({}).expect(422, { error: 'export_too_large' });
    for (const bad of [{ limit: 5 }, { sourceIp: ['x'] }, { includeTestActivity: 'yes' }, { relation: 'source' }])
      await run().send(bad).expect(400);
    expect(services.events.exported).not.toHaveBeenCalled();
    let release = (): void => {};
    services.events.ids.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = () => resolve([ID]);
        }),
    );
    const first = run()
      .send({})
      .expect(200)
      .then((response) => response);
    await vi.waitFor(() => expect(services.events.ids).toHaveBeenCalledTimes(3));
    await run().send({}).expect(409, { error: 'export_in_progress' });
    release();
    await first;
    await run().send({}).expect(200);
  });
  it('breaks the connection when reading fails halfway, so a cut file never looks complete', async () => {
    const { app, services } = setup(),
      c = await client(app);
    services.events.exported.mockImplementationOnce(async function* () {
      yield [
        {
          time: 'x',
          instanceId: 'x',
          service: null,
          eventType: 'x',
          sourceIp: null,
          sessionId: null,
          username: null,
          password: null,
          commandOrPath: null,
        },
      ];
      throw new Error('synthetic');
    });
    await expect(change(app, c, 'post', '/events/export').send({})).rejects.toThrow();
    await change(app, c, 'post', '/events/export').send({}).expect(200);
  });
  it('logs only the kind of error when an export fails halfway, never captured data', async () => {
    const { app, services, log } = setup(),
      c = await client(app),
      printed = vi.spyOn(console, 'error').mockImplementation(() => {});
    // Express prints unhandled errors outside the test environment.
    app.set('env', 'production');
    services.events.exported.mockImplementationOnce(async function* () {
      yield [
        {
          time: 'x',
          instanceId: 'x',
          service: null,
          eventType: 'x',
          sourceIp: null,
          sessionId: null,
          username: null,
          password: null,
          commandOrPath: null,
        },
      ];
      throw Object.assign(new Error('synthetic-captured-value'), { code: '22P02', detail: 'synthetic-captured-value' });
    });
    try {
      await expect(change(app, c, 'post', '/events/export').send({})).rejects.toThrow();
      expect(printed).not.toHaveBeenCalled();
    } finally {
      printed.mockRestore();
    }
    expect(log.error).toHaveBeenLastCalledWith({ type: 'Error', code: '22P02' }, 'Response failed');
    expect(JSON.stringify([log.info.mock.calls, log.warn.mock.calls, log.error.mock.calls])).not.toContain(
      'synthetic-captured-value',
    );
  });
  it('requests an assessment of a registered honeypot and accepts nothing else', async () => {
    const { app, services } = setup(),
      c = await client(app),
      path = '/honeypots/cowrie-lab/assessment-requests';
    expect((await change(app, c, 'post', path).expect(202)).body.state).toBe('pending');
    expect(services.assurance.requestAssessment).toHaveBeenCalledExactlyOnceWith('cowrie-lab');
    await change(app, c, 'post', path).send({ command: 'x' }).expect(400);
    await change(app, c, 'post', '/honeypots/unknown/assessment-requests').expect(404);
    await get(app, `/api/v1/assessments/comparison?first=${ID}&second=${ID}`, c).expect(409);
  });
});

describe('honeypot status', () => {
  it('is unknown without a recent, conclusive assessment', () => {
    const at = '2026-12-22T11:00:00.000Z';
    expect(honeypotStatus(null, NOW)).toMatchObject({
      status: 'unknown',
      statusReason: 'never_assessed',
      statusAsOf: null,
    });
    expect(honeypotStatus(report('2026-12-21T11:59:00.000Z'), NOW)).toMatchObject({
      status: 'unknown',
      statusReason: 'outdated',
      statusAsOf: '2026-12-21T11:59:00.000Z',
    });
    expect(honeypotStatus(report(at), NOW)).toMatchObject({
      status: 'available',
      statusReason: 'assessed',
      statusAsOf: at,
    });
    expect(honeypotStatus(report(at, 'Warning'), NOW).status).toBe('available');
    expect(honeypotStatus(report(at, 'Failed', 'Not Assessed'), NOW).status).toBe('unavailable');
    expect(honeypotStatus(report(at, 'Passed', 'Not Assessed'), NOW)).toMatchObject({
      status: 'unknown',
      statusReason: 'not_assessed',
    });
  });
});

describe('web configuration', () => {
  const base = {
    DATABASE_HOST: 'postgres',
    DATABASE_NAME: 'hia',
    DATABASE_USER: 'hia_web',
    DATABASE_PASSWORD_FILE: '/x',
  };
  it('accepts only the web role and safe origins', () => {
    expect(webConfigSchema.parse(base)).toMatchObject({
      HOST: '127.0.0.1',
      PORT: 3100,
      WEB_ORIGINS: [ORIGIN, 'http://localhost:3100'],
    });
    for (const user of ['hia_app', 'hia_admin'])
      expect(webConfigSchema.safeParse({ ...base, DATABASE_USER: user }).success).toBe(false);
    for (const origin of ['*', 'null', 'http://example.com', 'http://127.0.0.1:3100/', 'ftp://localhost', ''])
      expect(webConfigSchema.safeParse({ ...base, WEB_ORIGINS: origin }).success).toBe(false);
  });
});

describe('managing honeypots', () => {
  const send = async (app: Express, method: 'post' | 'put', path: string, body: object) => {
    const c = await client(app);
    return request(app)
      [method](`/api/v1${path}`)
      .set('Host', HOST)
      .set('Cookie', c.cookie)
      .set('X-CSRF-Token', c.csrf)
      .send(body);
  };
  it('shows what can be controlled, and keeps the names of removed honeypots', async () => {
    const { app } = setup(),
      c = await client(app),
      { body } = await get(app, '/api/v1/honeypots', c).expect(200);
    expect(
      body.items.map((h: { instanceId: string; template: string | null; operation: object | null }) => [
        h.instanceId,
        h.template,
        h.operation,
      ]),
    ).toEqual([
      ['cowrie-lab', null, null],
      ['opencanary-lab', null, null],
    ]);
    expect(body.removed).toEqual([
      {
        instanceId: 'file-server-0001',
        name: 'Old files',
        honeypotType: 'opencanary',
        removedAt: '2026-12-22T09:00:00.000Z',
      },
    ]);
    const templates = (await get(app, '/api/v1/honeypot-templates', c).expect(200)).body;
    expect(templates).toMatchObject({ limit: 2, used: 0 });
    expect(templates.items.map(({ key }: { key: string }) => key)).toEqual([
      'ssh-server',
      'web-server',
      'file-server',
      'web-and-file-server',
    ]);
  });
  it('records a request for the runner and audits it, but carries out nothing itself', async () => {
    const { app, services, log } = setup();
    const created = await send(app, 'post', '/honeypots', { template: 'ssh-server', name: 'Reception' });
    expect(created.status).toBe(202);
    expect(services.operations.create).toHaveBeenCalledExactlyOnceWith('ssh-server', 'Reception');
    expect((await send(app, 'post', '/honeypots/cowrie-lab/operations', { action: 'stop' })).body).toMatchObject({
      action: 'stop',
      state: 'pending',
    });
    expect(services.operations.request).toHaveBeenCalledExactlyOnceWith('cowrie-lab', 'stop');
    expect(log.info.mock.calls.map((call) => call[1])).toEqual(
      expect.arrayContaining(['honeypot creation requested', 'honeypot stop requested']),
    );
  });
  it('refuses unknown templates, names, actions and extra settings', async () => {
    const { app, services } = setup();
    for (const body of [
      {},
      { template: 'ssh-server' },
      { template: 'windows', name: 'A' },
      { template: 'ssh-server', name: '' },
      { template: 'ssh-server', name: '<b>' },
      { template: 'ssh-server', name: 'x'.repeat(61) },
      { template: 'ssh-server', name: 'A', image: 'evil' },
    ])
      expect((await send(app, 'post', '/honeypots', body)).status, JSON.stringify(body)).toBe(400);
    for (const body of [{}, { action: 'create' }, { action: 'exec' }, { action: 'stop', command: 'x' }])
      expect((await send(app, 'post', '/honeypots/cowrie-lab/operations', body)).status).toBe(400);
    expect(services.operations.create).not.toHaveBeenCalled();
    expect(services.operations.request).not.toHaveBeenCalled();
  });
  it('explains a conflict with its own code', async () => {
    const { app } = setup();
    expect(await send(app, 'post', '/honeypots', { template: 'ssh-server', name: 'Taken' })).toMatchObject({
      status: 409,
      body: { error: 'name_in_use' },
    });
    expect(await send(app, 'post', '/honeypots/cowrie-lab/operations', { action: 'restart' })).toMatchObject({
      status: 409,
      body: { error: 'operation_in_progress' },
    });
    expect(await send(app, 'post', '/honeypots/unknown/operations', { action: 'stop' })).toMatchObject({
      status: 404,
      body: { error: 'not_found' },
    });
  });
  it('shows what a deletion setting would delete, and changes it only from the current one', async () => {
    const { app, services, log } = setup(),
      c = await client(app);
    expect((await get(app, '/api/v1/retention', c).expect(200)).body).toEqual({
      current: { revisionId: ID, keepDays: null, createdAt: 'x' },
      stored: 100,
      protected: 4,
      options: [{ keepDays: 30, events: 60 }],
      lastRun: null,
    });
    expect(await send(app, 'put', '/retention', { baseRevisionId: ID, keepDays: 90 })).toMatchObject({
      status: 200,
      body: { keepDays: 90 },
    });
    expect(log.info).toHaveBeenCalledWith(expect.objectContaining({ keepDays: '90' }), 'automatic deletion changed');
    expect(await send(app, 'put', '/retention', { baseRevisionId: OTHER, keepDays: null })).toMatchObject({
      status: 409,
      body: { error: 'settings_changed' },
    });
    services.retention.update.mockClear();
    for (const keepDays of [0, 1, 29, 31, -30, '30', undefined])
      expect((await send(app, 'put', '/retention', { baseRevisionId: ID, keepDays })).status).toBe(400);
    expect(services.retention.update).not.toHaveBeenCalled();
  });
});
