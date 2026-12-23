import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import pg from 'pg';
import { labInstances } from '../assurance/lab.js';
import { EXPECTED_CHECKS } from '../assurance/check-catalog.js';
import { AssessmentRequestRepository } from '../assurance/management.js';
import { AssuranceRepository } from '../assurance/repository.js';
import { hashPassword } from '../auth/password.js';
import { SessionRepository, UserRepository } from '../auth/repository.js';
import { SignInLimiter } from '../auth/sign-in-limiter.js';
import { RULES } from '../intelligence/rules.js';
import { AnalysisStore } from '../intelligence/automatic.js';
import { TestActivityRepository } from '../intelligence/test-activity.js';
import { NormalizingEventStore } from '../normalization/processor.js';
import { createWebApp } from './app.js';
import { CONNECTION_SETTINGS, createServices } from './services.js';

const PASSWORD = 'synthetic-verification-password',
  CAPTURED = 'synthetic-captured-credential';
type Json = Record<string, any>;

/** Drives the real HTTP API with the restricted web role. It writes and keeps synthetic data, so it runs only on an empty isolated database. */
async function main(): Promise<void> {
  const pool = (user: string, file: string, options?: string): pg.Pool =>
    new pg.Pool({
      host: 'postgres',
      database: 'hia',
      user,
      password: readFileSync(`/run/postgres/${file}`, 'utf8').trim(),
      max: 3,
      options,
    });
  const admin = pool('hia_admin', 'password'),
    app = pool('hia_app', 'app-password'),
    web = pool('hia_web', 'web-password', CONNECTION_SETTINGS);
  const count = async (table: string): Promise<number> =>
    (await admin.query(`SELECT count(*)::int AS n FROM hia.${table}`)).rows[0].n as number;
  if ((await count('web_users')) || (await count('raw_events'))) throw new Error('Not an empty isolated database');

  // Users, honeypots and events, written with the roles that write them in operation.
  const users = new UserRepository(admin);
  assert.equal(await users.create('verifier', await hashPassword(PASSWORD)), true);
  assert.equal(await users.create('Verifier', await hashPassword(PASSWORD)), false);
  const assurance = new AssuranceRepository(app);
  for (const instance of labInstances) await assurance.register(instance);
  const [ssh, http] = labInstances as readonly [(typeof labInstances)[0], (typeof labInstances)[0]];
  const marker = (
    await new TestActivityRepository(app).record({
      purpose: 'experiment',
      instanceId: ssh.instanceId,
      assessmentId: null,
      match: 'marker',
      seconds: 60,
    })
  ).marker!;
  const store = new NormalizingEventStore(app),
    base = Date.now() + 1000;
  const save = async (instance: typeof ssh, event: Json): Promise<string> => {
    const eventId = randomUUID();
    await store.insert({
      version: 1,
      eventId,
      sourceId: instance.sourceId,
      sourceType: instance.honeypotType,
      receivedAt: new Date().toISOString(),
      rawEvent: JSON.stringify(event),
    });
    return eventId;
  };
  const login = (n: number, username: string, src = '192.0.2.50'): Json => ({
    eventid: 'cowrie.login.failed',
    timestamp: new Date(base + n * 100).toISOString(),
    src_ip: src,
    protocol: 'ssh',
    session: `s${n}`,
    username,
    password: CAPTURED,
    message: `login attempt [${username}/${CAPTURED}] failed`,
  });
  const failures: string[] = [];
  for (let n = 0; n < 5; n++) failures.push(await save(ssh, login(n, '<script>alert(1)</script>')));
  const labelled = await save(ssh, login(6, marker, '192.0.2.60'));
  const canary = await save(http, {
    logtype: 3001,
    utc_time: new Date(base + 700).toISOString().replace('T', ' ').replace('Z', '000'),
    src_host: '192.0.2.50',
    dst_port: 8080,
    logdata: { USERNAME: 'admin', PASSWORD: CAPTURED },
  });
  const broken = await save(ssh, { nothing: true });
  const analysis = new AnalysisStore(app);
  while (await analysis.processOne());

  const log: unknown[] = [],
    record = (details: object, message: string): void => {
      log.push([details, message]);
    };
  // The allowed host includes the port, so find a free one first.
  const probe = createServer().listen(0, '127.0.0.1');
  await new Promise((resolve) => probe.once('listening', resolve));
  const { port } = probe.address() as AddressInfo,
    url = `http://127.0.0.1:${port}`;
  await new Promise((resolve) => probe.close(resolve));
  const listener = createWebApp({
    services: createServices(web),
    users: new UserRepository(web),
    sessions: new SessionRepository(web),
    limiter: new SignInLimiter(),
    origins: [url],
    ready: async () => true,
    log: { info: record, warn: record, error: record },
  }).listen(port, '127.0.0.1');
  await new Promise((resolve) => listener.once('listening', resolve));

  let cookie = '',
    csrf = '';
  const call = async (method: string, path: string, expected: number, body?: Json): Promise<Json> => {
    const response = await fetch(`${url}/api/v1${path}`, {
      method,
      headers: { cookie, 'x-csrf-token': csrf, ...(body && { 'content-type': 'application/json' }) },
      ...(body && { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    assert.equal(response.status, expected, `${method} ${path}: ${text}`);
    for (const value of response.headers.getSetCookie()) cookie = value.split(';')[0]!;
    if (!path.endsWith('/raw'))
      assert.ok(!text.includes(CAPTURED) && !text.includes('<script>'), `${path} exposes captured data`);
    return text ? (JSON.parse(text) as Json) : {};
  };
  const signIn = async (): Promise<void> => {
    csrf = (await call('POST', '/auth/sign-in', 200, { username: 'verifier', password: PASSWORD })).csrfToken as string;
  };
  try {
    await call('GET', '/overview', 401);
    await call('POST', '/auth/sign-in', 401, { username: 'verifier', password: 'wrong' });
    await signIn();
    const token = cookie.split('=')[1]!;
    assert.equal(
      (
        await admin.query(
          "SELECT count(*)::int AS n FROM hia.web_sessions WHERE token_sha256 = sha256(convert_to($1, 'UTF8'))",
          [token],
        )
      ).rows[0].n,
      1,
    );

    const overview = await call('GET', '/overview', 200),
      all = await call('GET', '/overview?includeTestActivity=true', 200);
    assert.deepEqual(
      [overview.totals, all.totals.events],
      [{ events: 6, uniqueSourceIps: 1, failedLogins: 6, honeypots: 2, alerts: 2 }, 7],
    );
    assert.deepEqual(
      [overview.breakdown.sources, all.breakdown.sources.length],
      [[{ value: '192.0.2.50', count: 6 }], 2],
    );
    assert.deepEqual(overview.activity.points.at(-1).instances, { [ssh.sourceId]: 5, [http.sourceId]: 1 });
    assert.equal(
      overview.activity.points.reduce((n: number, p: Json) => n + (p.count as number), 0),
      6,
    );
    assert.deepEqual(
      overview.honeypots.map((h: Json) => h.status),
      ['unknown', 'unknown'],
    );

    // Pages cover everything once, in order, in both directions.
    for (const order of ['newest', 'oldest']) {
      const seen: string[] = [];
      let cursor = '';
      do {
        const page = await call(
          'GET',
          `/events?includeTestActivity=true&order=${order}&limit=2${cursor && `&cursor=${cursor}`}`,
          200,
        );
        seen.push(...page.items.map((e: Json) => e.eventId as string));
        cursor = (page.nextCursor as string) ?? '';
      } while (cursor);
      const expected = [...failures, labelled, canary];
      assert.deepEqual(seen, order === 'oldest' ? expected : expected.reverse());
    }
    const items = async (query: string): Promise<string[]> =>
      (await call('GET', `/events?order=oldest&${query}`, 200)).items.map((e: Json) => e.eventId as string);
    assert.deepEqual(await items(''), [...failures, canary]);
    assert.deepEqual(await items('service=http'), [canary]);
    assert.deepEqual(await items('eventType=3001&eventType=nothing'), [canary]);
    assert.deepEqual(await items(`instanceId=${ssh.instanceId}`), failures);
    assert.deepEqual(await items('sourceIp=192.0.2.60&includeTestActivity=true'), [labelled]);
    assert.deepEqual(
      await items(`from=${new Date(base + 300).toISOString()}&to=${new Date(base + 500).toISOString()}`),
      failures.slice(3),
    );

    const totals = async (query: string): Promise<number> =>
      (await call('GET', `/events?limit=1&${query}`, 200)).total as number;
    assert.deepEqual(
      [
        await totals(''),
        await totals('includeTestActivity=true'),
        await totals('service=http'),
        await totals('service=http&eventType=cowrie.login.failed'),
        await totals('sourceIp=192.0.2.50&service=ssh'),
      ],
      [6, 7, 1, 0, 5],
    );
    assert.deepEqual(await call('GET', '/event-filters', 200), {
      instances: [ssh.instanceId, http.instanceId],
      eventTypes: ['3001', 'cowrie.login.failed'],
      services: ['http', 'ssh'],
    });
    assert.deepEqual(await items(`relatedTo=${failures[1]}&relation=source`), [...failures, canary]);
    assert.deepEqual(await items(`relatedTo=${failures[1]}&relation=source&service=http`), [canary]);
    assert.deepEqual(await items(`relatedTo=${failures[1]}&relation=session`), [failures[1]]);
    await call('GET', `/events?relatedTo=${canary}&relation=session`, 404);

    // The file has the events and the order of the list, for every combination of filters.
    const csv = async (body: Json, expected = 200): Promise<string[][]> => {
      const response = await fetch(`${url}/api/v1/events/export`, {
          method: 'POST',
          headers: { cookie, 'x-csrf-token': csrf, 'content-type': 'application/json' },
          body: JSON.stringify(body),
        }),
        text = await response.text();
      assert.equal(response.status, expected, text);
      assert.ok(!text.includes(CAPTURED));
      return expected === 200
        ? text
            .replace(/\r\n$/, '')
            .split('\r\n')
            .slice(1)
            .map((line) => [...line.matchAll(/(?:^|,)(?:"((?:[^"]|"")*)"|([^,]*))/g)].map((m) => m[1] ?? m[2]!))
        : [];
    };
    for (const body of [
      {},
      { includeTestActivity: true },
      { service: ['http'] },
      { eventType: ['cowrie.login.failed'], sourceIp: ['192.0.2.50'] },
      { relatedTo: failures[1], relation: 'source' },
      { relatedTo: failures[1], relation: 'session' },
    ] as Json[])
      for (const order of ['newest', 'oldest']) {
        const query = new URLSearchParams(
            Object.entries({ ...body, order }).map(([name, value]) => [name, String(value)]),
          ),
          listed = (await call('GET', `/events?${query}`, 200)).items as Json[];
        assert.deepEqual(
          (await csv({ ...body, order })).map((row) => [row[0], row[1], row[2], row[3], row[4], row[10]]),
          listed.map((e) => [e.time, e.instanceId, e.service, e.eventType, e.sourceIp, String(e.testActivity)]),
        );
        const strip = await call(
          'GET',
          `/events/activity?${new URLSearchParams([...query].filter(([name]) => name !== 'order'))}`,
          200,
        );
        assert.equal(
          (strip.points as Json[]).reduce((n, p) => n + (p.count as number), 0),
          listed.length,
        );
      }
    assert.deepEqual((await csv({ service: ['ssh'], order: 'oldest' }))[0]!.slice(6, 10), [
      's0',
      '<script>alert(1)</script>',
      '[masked]',
      '',
    ]);
    assert.deepEqual((await csv({ service: ['http'] }))[0]!.slice(7, 10), ['admin', '[masked]', '']);
    await csv({ service: ['nothing'] }, 422);

    // Days and hours start in the chosen zone, also one with half hours, and an earlier week is compared only if it is complete.
    const recentWeek = await call('GET', '/overview/week', 200),
      india = await call('GET', '/overview/week?timeZone=Asia/Kolkata&includeTestActivity=true', 200);
    assert.deepEqual(
      [recentWeek.days.length, recentWeek.previous, recentWeek.days.at(-1).start.slice(10)],
      [7, null, 'T00:00:00Z'],
    );
    assert.deepEqual(
      [recentWeek, india].map((week) => (week.hours as Json[]).reduce((n, h) => n + (h.count as number), 0)),
      [6, 7],
    );
    assert.deepEqual([india.days[0].start.slice(10), india.hours[0].start.slice(14)], ['T18:30:00Z', '30:00Z']);
    assert.deepEqual(
      recentWeek.instances.map((i: Json) => [
        i.instanceId,
        i.events,
        i.uniqueSourceIps,
        i.alerts,
        i.days.length,
        i.services,
      ]),
      [
        [ssh.instanceId, 5, 1, 2, 7, [{ value: 'ssh', count: 5 }]],
        [http.instanceId, 1, 1, 0, 7, [{ value: 'http', count: 1 }]],
      ],
    );
    assert.deepEqual(recentWeek.days.at(-1), {
      start: recentWeek.days.at(-1).start,
      available: true,
      events: 6,
      uniqueSourceIps: 1,
      failedLogins: 6,
      alerts: 2,
    });
    assert.deepEqual(
      [recentWeek.totals, recentWeek.days[0].available, recentWeek.instances[1].days.map((d: Json) => d.available)],
      [
        { events: 6, uniqueSourceIps: 1, failedLogins: 6, alerts: 2 },
        false,
        [false, false, false, false, false, false, true],
      ],
    );
    for (const path of [
      '/overview/week?timeZone=Nowhere/Land',
      '/overview?timeZone=Nowhere/Land',
      '/events/activity?timeZone=Nowhere/Land',
    ])
      await call('GET', path, 400);

    // A period is zero only if a registered honeypot delivered something in it.
    const hour = (offset: number): string =>
      new Date(Math.floor(Date.now() / 3_600_000) * 3_600_000 + offset * 3_600_000).toISOString();
    await admin.query(
      `INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
      VALUES (gen_random_uuid(), $1, 'cowrie', $2, 1, '"x"'), (gen_random_uuid(), 'unregistered', 'cowrie', $3, 1, '"x"')`,
      [ssh.sourceId, hour(-5), hour(-8)],
    );
    const quiet = (await call('GET', `/overview?from=${hour(-10)}`, 200)).activity.points as Json[];
    assert.deepEqual(
      quiet.filter((p) => p.count === 0).map((p) => Date.parse(p.start as string)),
      [Date.parse(hour(-5))],
    );

    const details = await call('GET', `/events/${failures[0]}`, 200);
    assert.deepEqual(
      [details.attributes.password, details.attributes.username, details.message, details.testActivity],
      ['[masked]', '<script>alert(1)</script>', 'login attempt [[masked]] failed', false],
    );
    assert.equal((await call('GET', `/events/${labelled}`, 200)).testActivity, true);
    assert.equal((await call('GET', `/events/${canary}`, 200)).attributes.logdata.PASSWORD, '[masked]');
    assert.equal(
      JSON.parse((await call('GET', `/events/${failures[0]}/raw`, 200)).rawEvent as string).password,
      CAPTURED,
    );
    await call('GET', `/events/${broken}`, 404);
    await call('GET', `/events/${broken}/raw`, 200);

    const alerts = await call('GET', `/alerts?sourceIp=192.0.2.50&severity=medium&instanceId=${ssh.instanceId}`, 200);
    assert.deepEqual([alerts.items.length, alerts.total], [1, 1]);
    // The user name in the first login is a script, which is an attack of its own.
    const script = (await call('GET', '/alerts?severity=high', 200)).items as Json[];
    assert.deepEqual(
      script.map((a) => [a.rule.key, a.matches.count]),
      [['injection_attempt', 1]],
    );
    assert.deepEqual(
      (await call('GET', `/alerts/${script[0]!.alertId as string}`, 200)).evidence.map((e: Json) => e.eventId),
      [failures[0]],
    );
    assert.equal((await call('GET', '/alerts', 200)).total, 2);
    const alert = await call('GET', `/alerts/${alerts.items[0].alertId}`, 200);
    assert.deepEqual(
      [alert.severity, alert.rule.threshold, alert.evidence.map((e: Json) => e.eventId)],
      ['medium', 5, failures],
    );
    assert.deepEqual(
      [alert.matches.count, alert.matches.countIsMinimum, alert.matches.offsetsMs],
      [5, false, [0, 100, 200, 300, 400]],
    );
    assert.deepEqual(
      [alert.evidence[0].username, alert.evidence[0].password],
      ['<script>alert(1)</script>', '[masked]'],
    );
    assert.deepEqual(alerts.items[0].matches, alert.matches);
    // Later failures of the same burst count, but not those after a full window without one, or from elsewhere.
    for (const [n, address] of [
      [100, undefined],
      [650, undefined],
      [1300, undefined],
      [120, '192.0.2.70'],
    ] as const)
      await save(ssh, login(n, 'later', address));
    assert.deepEqual(
      (await call('GET', `/alerts/${alert.alertId}`, 200)).matches.offsetsMs,
      [0, 100, 200, 300, 400, 10_000, 65_000],
    );
    await admin.query(
      `WITH later AS (DELETE FROM hia.normalized_events WHERE attributes->>'username' = 'later' RETURNING raw_event_id) SELECT count(*) FROM later`,
    );
    await admin.query("DELETE FROM hia.raw_events WHERE raw_event::text LIKE '%later%'");
    const summary = await call('GET', '/source-activity?sourceIp=192.0.2.50', 200),
      { firstAt, lastAt } = summary;
    const activity = { events: 6, failedLogins: summary.failedLogins, firstAt, lastAt, services: summary.services };
    assert.equal(summary.failedLogins, 6);
    assert.deepEqual(
      summary.services.map((s: Json) => [s.value, s.count]),
      [
        ['ssh', 5],
        ['http', 1],
      ],
    );
    assert.ok(Date.parse(firstAt) <= Date.parse(lastAt));
    assert.deepEqual(await call('GET', '/source-activity?sourceIp=198.51.100.77', 200), {
      events: 0,
      failedLogins: 0,
      firstAt: null,
      lastAt: null,
      services: [],
      instances: [],
      eventTypes: [],
      sourceIp: '198.51.100.77',
      includesTestActivity: false,
    });
    assert.deepEqual(await call('GET', `/alerts/${alert.alertId}/source`, 200), {
      ...activity,
      instances: [
        { value: ssh.sourceId, honeypotType: 'cowrie', count: 5 },
        { value: http.sourceId, honeypotType: 'opencanary', count: 1 },
      ],
      eventTypes: [
        { value: 'cowrie.login.failed', count: 5 },
        { value: '3001', count: 1 },
      ],
      sourceIp: '192.0.2.50',
      includesTestActivity: false,
    });
    const related = await call('GET', `/alerts/${alert.alertId}/correlations`, 200);
    assert.deepEqual([related.total, related.items[0].eventCount, related.items[0].instances.length], [1, 6, 2]);
    assert.deepEqual(
      (await call('GET', `/events/${failures[2]}`, 200)).alerts.map((a: Json) => a.alertId),
      [alert.alertId],
    );
    assert.deepEqual((await call('GET', `/events/${canary}`, 200)).alerts, []);
    assert.deepEqual(
      await call('GET', '/alerts?from=2030-01-01T00:00:00Z', 200).then((page) => [page.items.length, page.total]),
      [0, 0],
    );

    assert.deepEqual((await call('GET', '/alerts?rule=repeated_failed_authentication', 200)).total, 1);
    assert.deepEqual((await call('GET', '/alerts?rule=download_command&rule=reverse_shell', 200)).total, 0);
    await call('GET', '/alerts?rule=unknown_rule', 400);

    const rules = async (): Promise<Json[]> => (await call('GET', '/detection-rules', 200)).items as Json[],
      KEY = 'repeated_failed_authentication';
    const catalogue = await rules(),
      settings = catalogue.find((rule) => rule.key === KEY)!,
      change = { baseRevisionId: settings.revisionId as string, enabled: true, threshold: 7, windowSeconds: 90 };
    assert.deepEqual(
      [catalogue.length, catalogue.every((rule) => rule.enabled), settings.alerts, settings.limits],
      [RULES.length, true, 1, { threshold: [2, 100], windowSeconds: [1, 86_400] }],
    );
    const changed = await call('PUT', `/detection-rules/${KEY}`, 200, change);
    assert.equal(changed.threshold, 7);
    assert.notEqual(changed.revisionId, settings.revisionId);
    await call('PUT', `/detection-rules/${KEY}`, 409, change);
    assert.equal(
      (await call('PUT', `/detection-rules/${KEY}`, 200, { ...change, baseRevisionId: changed.revisionId })).revisionId,
      changed.revisionId,
    );
    assert.equal(await count('detection_rule_settings'), RULES.length + 1);
    assert.deepEqual(
      (await call('GET', `/detection-rules/${KEY}/revisions`, 200)).items.map((r: Json) => [r.revisionId, r.threshold]),
      [
        [changed.revisionId, 7],
        [settings.revisionId, 5],
      ],
    );
    // Switching one rule off leaves the others as they are.
    const single = catalogue.find((rule) => rule.key === 'download_command')!,
      off = {
        baseRevisionId: single.revisionId as string,
        enabled: false,
        threshold: 1,
        windowSeconds: single.windowSeconds as number,
      };
    assert.equal((await call('PUT', '/detection-rules/download_command', 200, off)).enabled, false);
    assert.deepEqual(
      (await rules()).filter((rule) => !rule.enabled).map((rule) => rule.key),
      ['download_command'],
    );
    await call('PUT', '/detection-rules/reverse_shell', 400, { ...off, threshold: 2 });
    await call('PUT', '/detection-rules/unknown_rule', 404, off);
    await call('GET', '/detection-rules/unknown_rule/revisions', 404);

    const latestRequest = async (id: string): Promise<Json | null> =>
      (await call('GET', `/honeypots/${id}/assessment-requests/latest`, 200)).request as Json | null;
    assert.equal(await latestRequest(ssh.instanceId), null);
    const requested = await call('POST', `/honeypots/${ssh.instanceId}/assessment-requests`, 202);
    assert.equal(
      (await call('POST', `/honeypots/${ssh.instanceId}/assessment-requests`, 202)).requestId,
      requested.requestId,
    );
    assert.equal((await call('GET', `/assessment-requests/${requested.requestId}`, 200)).state, 'pending');
    assert.equal((await latestRequest(ssh.instanceId))?.requestId, requested.requestId);
    assert.equal(await latestRequest(http.instanceId), null);
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}/assessments/latest`, 200)).report, null);
    const finish = async (status: 'Passed' | 'Failed'): Promise<string> => {
      const id = await assurance.start(ssh.instanceId, 60_000),
        at = new Date().toISOString();
      for (const checkId of ['health.honeypot-container', 'health.expected-services'])
        await assurance.record(id, {
          checkId,
          category: 'health',
          status,
          startedAt: at,
          endedAt: at,
          evidence: { a: 1 },
          recommendation: null,
        });
      await assurance.complete(id, status, 2);
      return id;
    };
    // A period without a finished assessment has none, whatever other periods have. The totals are those of the explorer.
    const reportFor = (query = ''): Promise<Json> =>
      call(
        'GET',
        `/report?from=${new Date(base - 3_600_000).toISOString()}&to=${new Date(base + 3_600_000).toISOString()}${query}`,
        200,
      );
    const empty = await reportFor();
    assert.deepEqual(
      [empty.totals, empty.assurance.map((a: Json) => a.assessment)],
      [{ events: 6, uniqueSourceIps: 1, failedLogins: 6, alerts: 2 }, [null, null]],
    );
    assert.equal((await reportFor('&includeTestActivity=true')).totals.events, 7);
    assert.deepEqual(
      [
        empty.alerts.map((a: Json) => [a.alertId, a.matches.count]),
        (empty.rules as Json[]).find((rule) => rule.key === KEY)!.threshold,
        empty.alertsByRule.map((r: Json) => [r.key, r.count]),
        empty.services.length,
        empty.eventTypes.length,
      ],
      [
        [
          [alert.alertId, 5],
          [script[0]!.alertId, 1],
        ],
        7,
        [
          ['injection_attempt', 1],
          [KEY, 1],
        ],
        2,
        2,
      ],
    );
    assert.ok(!/session|username|attributes|rawEvent|evidence"/i.test(JSON.stringify(empty)));
    const first = await finish('Passed');
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}`, 200)).status, 'available');
    const second = await finish('Failed');
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}`, 200)).status, 'unavailable');
    const assessed = (await reportFor()).assurance as Json[];
    assert.deepEqual(
      [assessed[0]!.assessment.assessmentId, assessed[0]!.assessment.findings.length, assessed[1]!.assessment],
      [second, 2, null],
    );
    assert.equal(
      (await call('GET', `/report?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z`, 200)).assurance[0].assessment,
      null,
    );
    assert.deepEqual(
      (await call('GET', `/honeypots/${ssh.instanceId}/assessments`, 200)).items.map(
        (item: Json) => item.results['health.expected-services'],
      ),
      ['Failed', 'Passed'],
    );
    assert.deepEqual((await call('GET', `/honeypots/${ssh.instanceId}/assessments?limit=1`, 200)).nextBefore, second);
    assert.equal(
      (await call('GET', `/honeypots/${ssh.instanceId}/assessments?before=${second}`, 200)).items[0].assessmentId,
      first,
    );
    assert.deepEqual(
      (await call('GET', `/assessments/comparison?first=${second}&second=${first}`, 200)).checks.map(
        (c: Json) => c.change,
      ),
      ['worsened', 'worsened'],
    );
    // Stored as passed, but with two of the fifteen expected checks.
    assert.equal((await call('GET', `/assessments/${first}`, 200)).overallResult, 'Not Assessed');
    assert.deepEqual(
      (await call('GET', `/honeypots/${ssh.instanceId}/assessments`, 200)).items.map(
        (item: Json) => item.overallResult,
      ),
      ['Failed', 'Not Assessed'],
    );
    const claimed = async (checks: readonly string[]): Promise<Json> => {
      const request = await call('POST', `/honeypots/${http.instanceId}/assessment-requests`, 202),
        at = new Date().toISOString();
      const { assessmentId } = (await new AssessmentRequestRepository(app).claim([http.instanceId], 60_000))!;
      for (const checkId of checks)
        await assurance.record(assessmentId, {
          checkId,
          category: 'health',
          status: 'Passed',
          startedAt: at,
          endedAt: at,
          evidence: { a: 1 },
          recommendation: null,
        });
      assert.equal(await assurance.complete(assessmentId, 'Passed', checks.length), true);
      const results = [
        (await call('GET', `/assessment-requests/${request.requestId}`, 200)).overallResult,
        (await latestRequest(http.instanceId))?.overallResult,
        (await call('GET', `/honeypots/${http.instanceId}/assessments`, 200)).items[0].overallResult,
        (await call('GET', `/honeypots/${http.instanceId}`, 200)).latestAssessment.overallResult,
        (await reportFor()).assurance[1].assessment.overallResult,
      ];
      assert.equal(new Set(results).size, 1, `Results differ: ${results.join(', ')}`);
      return results[0];
    };
    assert.equal(await claimed(EXPECTED_CHECKS.slice(0, 13)), 'Not Assessed');
    assert.equal(await claimed(EXPECTED_CHECKS), 'Passed');
    await admin.query(
      "UPDATE hia.assessments SET started_at = started_at - interval '3 days', completed_at = completed_at - interval '2 days'",
    );
    assert.deepEqual(await call('GET', `/honeypots/${ssh.instanceId}`, 200).then((h) => [h.status, h.statusReason]), [
      'unknown',
      'outdated',
    ]);

    // The logins of an alert can later be labelled as test activity. The alert stays, so the report must still open.
    await admin.query(
      `INSERT INTO hia.test_activities(activity_id, purpose, instance_id, source_ip, starts_at, ends_at) VALUES (gen_random_uuid(), 'experiment', $1, '192.0.2.50', $2::timestamptz, $2::timestamptz + interval '1 minute')`,
      [ssh.instanceId, new Date(base - 1000).toISOString()],
    );
    const relabelled = (await reportFor()).alerts as Json[];
    assert.deepEqual(
      relabelled.filter((a) => a.rule.key === KEY).map((a) => [a.alertId, a.matches]),
      [[alert.alertId, { count: 5, countIsMinimum: true, lastAt: alert.observedTo, offsetsMs: [] }]],
    );

    // One source that keeps coming back raises many alerts. Their failed logins must still be counted well within the query limit. The dates are after the test labels, as in real use.
    await admin.query(`CREATE TEMP TABLE persistent AS SELECT gen_random_uuid() AS id, n, timestamptz '2030-01-10T00:00:00Z' + (n / 50) * interval '10 minutes' + (n % 50) * interval '1 second' AS at FROM generate_series(0, 4999) n;
      INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event) SELECT id, '${ssh.sourceId}', 'cowrie', at, 1, '"x"' FROM persistent;
      INSERT INTO hia.normalized_events(raw_event_id, original_event_type, category, occurred_at, source_ip, attributes, analysis_pending) SELECT id, 'cowrie.login.failed', 'authentication', at, '192.0.2.99', '{}', false FROM persistent;
      INSERT INTO hia.detection_alerts(alert_id, rule_revision_id, rule_key, scope, threshold, window_seconds, severity, observed_from, observed_to, source_id, honeypot_type, source_ip, evidence_ids, description)
        SELECT gen_random_uuid(), '${settings.revisionId as string}', 'repeated_failed_authentication', 'exclude-known-test', 5, 60, 'medium', min(at), max(at), '${ssh.sourceId}', 'cowrie', '192.0.2.99', array_agg(id ORDER BY at), 'x' FROM persistent WHERE n % 50 < 5 GROUP BY n / 50;
      INSERT INTO hia.test_activities(activity_id, purpose, instance_id, source_ip, starts_at, ends_at) SELECT gen_random_uuid(), 'experiment', '${ssh.instanceId}', '192.0.2.249', at, at + interval '1 minute' FROM (SELECT timestamptz '2029-12-01T00:00:00Z' + n * interval '1 hour' AS at FROM generate_series(1, 30) n) labels;
      ANALYZE`);
    const asked = performance.now(),
      many = await call('GET', '/alerts?sourceIp=192.0.2.99&limit=100', 200);
    const took = Math.round(performance.now() - asked);
    console.log(`Alerts of a persistent source: ${took} ms`);
    assert.ok(took < 5000, `Alerts of a persistent source took ${took} ms`);
    assert.deepEqual(
      [many.items.length, new Set(many.items.map((item: Json) => item.matches.count))],
      [100, new Set([50])],
    );

    // A list masks a message like the details do, also when only the whole event shows what is secret.
    const nested = await save(ssh, {
      eventid: 'cowrie.command.input',
      timestamp: new Date(base + 2000).toISOString(),
      src_ip: '192.0.2.80',
      session: 'm1',
      input: 'x',
      message: `CMD: use ${CAPTURED} now`,
      details: { api_token: CAPTURED },
    });
    const long = await save(ssh, {
      eventid: 'cowrie.command.input',
      timestamp: new Date(base + 2100).toISOString(),
      src_ip: '192.0.2.80',
      session: 'm2',
      input: 'x',
      message: `CMD: echo root:${CAPTURED} ${'#'.repeat(3000)} | chpasswd`,
    });
    const listed = (await call('GET', '/events?sourceIp=192.0.2.80&order=oldest', 200)).items as Json[];
    assert.deepEqual(
      listed.map((e) => [e.eventId, e.message]),
      [
        [nested, 'CMD: use [masked] now'],
        [long, '[masked]'],
      ],
    );
    for (const e of listed) assert.equal(e.message, (await call('GET', `/events/${e.eventId as string}`, 200)).message);

    // Lists that end at 50 say so.
    await admin.query(`CREATE TEMP TABLE kinds AS SELECT gen_random_uuid() AS id, n FROM generate_series(1, 51) n;
      INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event) SELECT id, '${ssh.sourceId}', 'cowrie', '${new Date(base).toISOString()}', 1, '"x"' FROM kinds;
      INSERT INTO hia.normalized_events(raw_event_id, original_event_type, category, protocol, source_ip, attributes, analysis_pending) SELECT id, 'kind-' || n, 'other', 'p' || n, '192.0.2.81', '{}', false FROM kinds`);
    const cut = await reportFor();
    assert.deepEqual(
      [
        cut.eventTypes.length,
        cut.eventTypesTruncated,
        cut.services.length,
        cut.servicesTruncated,
        empty.eventTypesTruncated,
        empty.servicesTruncated,
      ],
      [50, true, 50, true, false, false],
    );

    // Sessions end by signing out, idling, reaching the absolute limit, or a password change.
    await call('POST', '/auth/sign-out', 204);
    cookie = `hia_session=${token}`;
    await call('GET', '/auth/session', 401);
    for (const expire of [
      "last_seen_at = clock_timestamp() - interval '31 minutes'",
      "created_at = created_at - interval '13 hours', expires_at = clock_timestamp() - interval '1 second'",
    ]) {
      await signIn();
      await call('GET', '/auth/session', 200);
      await admin.query(`UPDATE hia.web_sessions SET ${expire}`);
      await call('GET', '/auth/session', 401);
    }
    // Repeated background requests do not extend a session, and stop working when it ends.
    await signIn();
    await admin.query("UPDATE hia.web_sessions SET last_seen_at = clock_timestamp() - interval '29 minutes'");
    const seen = async (): Promise<string> =>
        String((await admin.query('SELECT max(last_seen_at)::text AS at FROM hia.web_sessions')).rows[0].at),
      before = await seen();
    const background = async (): Promise<number> =>
      (
        await fetch(`${url}/api/v1/honeypots/${ssh.instanceId}/assessment-requests/latest`, {
          headers: { cookie, 'x-background': '1' },
        })
      ).status;
    assert.equal(await background(), 200);
    assert.equal(await seen(), before);
    await admin.query("UPDATE hia.web_sessions SET last_seen_at = clock_timestamp() - interval '31 minutes'");
    assert.equal(await background(), 401);
    await signIn();
    assert.equal(await count('web_sessions'), 1); // Expired ones were removed.
    assert.equal(await users.changePassword('verifier', await hashPassword(`${PASSWORD}-2`)), true);
    await call('GET', '/auth/session', 401);
    await call('POST', '/auth/sign-in', 401, { username: 'verifier', password: PASSWORD });
    assert.ok(
      !JSON.stringify(log).includes(CAPTURED) &&
        !JSON.stringify(log).includes(PASSWORD) &&
        !JSON.stringify(log).includes(token),
    );

    const denied = async (db: pg.Pool, sql: string): Promise<void> => {
      await assert.rejects(db.query(sql), (error: { code?: string }) => error.code === '42501', sql);
    };
    for (const sql of [
      "INSERT INTO hia.web_users(user_id,username,password_hash,role) VALUES (gen_random_uuid(),'x','x','administrator')",
      "UPDATE hia.web_users SET password_hash='x'",
      'DELETE FROM hia.web_users',
      'UPDATE hia.web_sessions SET expires_at=now()',
      'DELETE FROM hia.raw_events',
      'UPDATE hia.normalized_events SET analysis_pending=false',
      'INSERT INTO hia.raw_events DEFAULT VALUES',
      'DELETE FROM hia.detection_alerts',
      'INSERT INTO hia.detection_alerts DEFAULT VALUES',
      'UPDATE hia.detection_rule_settings SET threshold=2',
      'INSERT INTO hia.detection_rule_settings(created_at) VALUES (now())',
      'INSERT INTO hia.assessments DEFAULT VALUES',
      "UPDATE hia.assessments SET state='interrupted'",
      'INSERT INTO hia.test_activities DEFAULT VALUES',
      'INSERT INTO hia.assessment_check_results DEFAULT VALUES',
      'SELECT content FROM hia.quarantined_messages',
      'CREATE TABLE hia.x()',
      'CREATE TABLE public.x()',
    ])
      await denied(web, sql);
    for (const sql of [
      'SELECT 1 FROM hia.web_users',
      'SELECT 1 FROM hia.web_sessions',
      "INSERT INTO hia.web_users(username) VALUES ('x')",
    ])
      await denied(app, sql);
    console.log('Web API PostgreSQL verification passed.');
  } finally {
    listener.closeAllConnections();
    listener.close();
    await Promise.all([admin.end(), app.end(), web.end()]);
  }
}
main().catch((error: unknown) => {
  console.error('Web API verification failed:', error instanceof Error ? error.message : 'unknown');
  process.exitCode = 1;
});
