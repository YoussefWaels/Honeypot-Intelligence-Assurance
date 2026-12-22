import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import pg from 'pg';
import { labInstances } from '../assurance/lab.js';
import { AssuranceRepository } from '../assurance/repository.js';
import { hashPassword } from '../auth/password.js';
import { SessionRepository, UserRepository } from '../auth/repository.js';
import { SignInLimiter } from '../auth/sign-in-limiter.js';
import { AnalysisStore } from '../intelligence/automatic.js';
import { TestActivityRepository } from '../intelligence/test-activity.js';
import { NormalizingEventStore } from '../normalization/processor.js';
import { createWebApp } from './app.js';
import { createServices } from './services.js';

const PASSWORD = 'synthetic-verification-password', CAPTURED = 'synthetic-captured-credential';
type Json = Record<string, any>;

/** Drives the real HTTP API with the restricted web role. It writes and keeps synthetic data, so it runs only on an empty isolated database. */
async function main(): Promise<void> {
  const pool = (user: string, file: string): pg.Pool => new pg.Pool({ host: 'postgres', database: 'hia', user, password: readFileSync(`/run/postgres/${file}`, 'utf8').trim(), max: 3 });
  const admin = pool('hia_admin', 'password'), app = pool('hia_app', 'app-password'), web = pool('hia_web', 'web-password');
  const count = async (table: string): Promise<number> => (await admin.query(`SELECT count(*)::int AS n FROM hia.${table}`)).rows[0].n as number;
  if (await count('web_users') || await count('raw_events')) throw new Error('Not an empty isolated database');

  // Users, honeypots and events, written with the roles that write them in operation.
  const users = new UserRepository(admin);
  assert.equal(await users.create('verifier', await hashPassword(PASSWORD)), true);
  assert.equal(await users.create('Verifier', await hashPassword(PASSWORD)), false);
  const assurance = new AssuranceRepository(app);
  for (const instance of labInstances) await assurance.register(instance);
  const [ssh, http] = labInstances as readonly [typeof labInstances[0], typeof labInstances[0]];
  const marker = (await new TestActivityRepository(app).record({ purpose: 'experiment', instanceId: ssh.instanceId, assessmentId: null, match: 'marker', seconds: 60 })).marker!;
  const store = new NormalizingEventStore(app), base = Date.now() + 1000;
  const save = async (instance: typeof ssh, event: Json): Promise<string> => {
    const eventId = randomUUID();
    await store.insert({ version: 1, eventId, sourceId: instance.sourceId, sourceType: instance.honeypotType, receivedAt: new Date().toISOString(), rawEvent: JSON.stringify(event) });
    return eventId;
  };
  const login = (n: number, username: string, src = '192.0.2.50'): Json => ({ eventid: 'cowrie.login.failed', timestamp: new Date(base + n * 100).toISOString(), src_ip: src, protocol: 'ssh', session: `s${n}`, username, password: CAPTURED, message: `login attempt [${username}/${CAPTURED}] failed` });
  const failures: string[] = [];
  for (let n = 0; n < 5; n++) failures.push(await save(ssh, login(n, '<script>alert(1)</script>')));
  const labelled = await save(ssh, login(6, marker, '192.0.2.60'));
  const canary = await save(http, { logtype: 3001, utc_time: new Date(base + 700).toISOString().replace('T', ' ').replace('Z', '000'), src_host: '192.0.2.50', dst_port: 8080, logdata: { USERNAME: 'admin', PASSWORD: CAPTURED } });
  const broken = await save(ssh, { nothing: true });
  const analysis = new AnalysisStore(app);
  while (await analysis.processOne());

  const log: unknown[] = [], record = (details: object, message: string): void => { log.push([details, message]); };
  // The allowed host includes the port, so find a free one first.
  const probe = createServer().listen(0, '127.0.0.1');
  await new Promise((resolve) => probe.once('listening', resolve));
  const { port } = probe.address() as AddressInfo, url = `http://127.0.0.1:${port}`;
  await new Promise((resolve) => probe.close(resolve));
  const listener = createWebApp({ services: createServices(web), users: new UserRepository(web), sessions: new SessionRepository(web), limiter: new SignInLimiter(), origins: [url],
    ready: async () => true, log: { info: record, warn: record, error: record } }).listen(port, '127.0.0.1');
  await new Promise((resolve) => listener.once('listening', resolve));

  let cookie = '', csrf = '';
  const call = async (method: string, path: string, expected: number, body?: Json): Promise<Json> => {
    const response = await fetch(`${url}/api/v1${path}`, { method, headers: { cookie, 'x-csrf-token': csrf, ...body && { 'content-type': 'application/json' } }, ...body && { body: JSON.stringify(body) } });
    const text = await response.text();
    assert.equal(response.status, expected, `${method} ${path}: ${text}`);
    for (const value of response.headers.getSetCookie()) cookie = value.split(';')[0]!;
    if (!path.endsWith('/raw')) assert.ok(!text.includes(CAPTURED) && !text.includes('<script>'), `${path} exposes captured data`);
    return text ? JSON.parse(text) as Json : {};
  };
  const signIn = async (): Promise<void> => { csrf = (await call('POST', '/auth/sign-in', 200, { username: 'verifier', password: PASSWORD })).csrfToken as string; };
  try {
    await call('GET', '/overview', 401);
    await call('POST', '/auth/sign-in', 401, { username: 'verifier', password: 'wrong' });
    await signIn();
    const token = cookie.split('=')[1]!;
    assert.equal((await admin.query("SELECT count(*)::int AS n FROM hia.web_sessions WHERE token_sha256 = sha256(convert_to($1, 'UTF8'))", [token])).rows[0].n, 1);

    const overview = await call('GET', '/overview', 200), all = await call('GET', '/overview?includeTestActivity=true', 200);
    assert.deepEqual([overview.totals, all.totals.events], [{ events: 6, uniqueSourceIps: 1, honeypots: 2, alerts: 1 }, 7]);
    assert.equal(overview.activity.points.reduce((n: number, p: Json) => n + (p.count as number), 0), 6);
    assert.deepEqual(overview.honeypots.map((h: Json) => h.status), ['unknown', 'unknown']);

    // Pages cover everything once, in order, in both directions.
    for (const order of ['newest', 'oldest']) {
      const seen: string[] = [];
      let cursor = '';
      do {
        const page = await call('GET', `/events?includeTestActivity=true&order=${order}&limit=2${cursor && `&cursor=${cursor}`}`, 200);
        seen.push(...page.items.map((e: Json) => e.eventId as string)); cursor = page.nextCursor as string ?? '';
      } while (cursor);
      const expected = [...failures, labelled, canary];
      assert.deepEqual(seen, order === 'oldest' ? expected : expected.reverse());
    }
    const items = async (query: string): Promise<string[]> => (await call('GET', `/events?order=oldest&${query}`, 200)).items.map((e: Json) => e.eventId as string);
    assert.deepEqual(await items(''), [...failures, canary]);
    assert.deepEqual(await items('service=http'), [canary]);
    assert.deepEqual(await items('eventType=3001&eventType=nothing'), [canary]);
    assert.deepEqual(await items(`instanceId=${ssh.instanceId}`), failures);
    assert.deepEqual(await items('sourceIp=192.0.2.60&includeTestActivity=true'), [labelled]);
    assert.deepEqual(await items(`from=${new Date(base + 300).toISOString()}&to=${new Date(base + 500).toISOString()}`), failures.slice(3));

    const totals = async (query: string): Promise<number> => (await call('GET', `/events?limit=1&${query}`, 200)).total as number;
    assert.deepEqual([await totals(''), await totals('includeTestActivity=true'), await totals('service=http'), await totals('service=http&eventType=cowrie.login.failed'), await totals('sourceIp=192.0.2.50&service=ssh')], [6, 7, 1, 0, 5]);
    assert.deepEqual(await call('GET', '/event-filters', 200), { instances: [ssh.instanceId, http.instanceId], eventTypes: ['3001', 'cowrie.login.failed'], services: ['http', 'ssh'] });
    assert.deepEqual(await items(`relatedTo=${failures[1]}&relation=source`), [...failures, canary]);
    assert.deepEqual(await items(`relatedTo=${failures[1]}&relation=source&service=http`), [canary]);
    assert.deepEqual(await items(`relatedTo=${failures[1]}&relation=session`), [failures[1]]);
    await call('GET', `/events?relatedTo=${canary}&relation=session`, 404);

    // A period is zero only if a registered honeypot delivered something in it.
    const hour = (offset: number): string => new Date(Math.floor(Date.now() / 3_600_000) * 3_600_000 + offset * 3_600_000).toISOString();
    await admin.query(`INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
      VALUES (gen_random_uuid(), $1, 'cowrie', $2, 1, '"x"'), (gen_random_uuid(), 'unregistered', 'cowrie', $3, 1, '"x"')`, [ssh.sourceId, hour(-5), hour(-8)]);
    const quiet = (await call('GET', `/overview?from=${hour(-10)}`, 200)).activity.points as Json[];
    assert.deepEqual(quiet.filter((p) => p.count === 0).map((p) => Date.parse(p.start as string)), [Date.parse(hour(-5))]);

    const details = await call('GET', `/events/${failures[0]}`, 200);
    assert.deepEqual([details.attributes.password, details.attributes.username, details.message, details.testActivity], ['[masked]', '<script>alert(1)</script>', 'login attempt [[masked]] failed', false]);
    assert.equal((await call('GET', `/events/${labelled}`, 200)).testActivity, true);
    assert.equal((await call('GET', `/events/${canary}`, 200)).attributes.logdata.PASSWORD, '[masked]');
    assert.equal(JSON.parse((await call('GET', `/events/${failures[0]}/raw`, 200)).rawEvent as string).password, CAPTURED);
    await call('GET', `/events/${broken}`, 404); await call('GET', `/events/${broken}/raw`, 200);

    const alerts = await call('GET', `/alerts?sourceIp=192.0.2.50&severity=medium&instanceId=${ssh.instanceId}`, 200);
    assert.deepEqual([alerts.items.length, alerts.total], [1, 1]);
    const alert = await call('GET', `/alerts/${alerts.items[0].alertId}`, 200);
    assert.deepEqual([alert.severity, alert.rule.threshold, alert.evidence.map((e: Json) => e.eventId)], ['medium', 5, failures]);
    const related = await call('GET', `/alerts/${alert.alertId}/correlations`, 200);
    assert.deepEqual([related.total, related.items[0].eventCount, related.items[0].instances.length], [1, 6, 2]);
    assert.deepEqual((await call('GET', `/events/${failures[2]}`, 200)).alerts.map((a: Json) => a.alertId), [alert.alertId]);
    assert.deepEqual((await call('GET', `/events/${canary}`, 200)).alerts, []);
    assert.deepEqual(await call('GET', '/alerts?from=2030-01-01T00:00:00Z', 200).then((page) => [page.items.length, page.total]), [0, 0]);

    const settings = await call('GET', '/detection-settings', 200), change = { baseRevisionId: settings.revisionId as string, enabled: true, threshold: 7, windowSeconds: 90 };
    const changed = await call('PUT', '/detection-settings', 200, change);
    assert.equal(changed.threshold, 7); assert.notEqual(changed.revisionId, settings.revisionId);
    await call('PUT', '/detection-settings', 409, change);
    assert.equal((await call('PUT', '/detection-settings', 200, { ...change, baseRevisionId: changed.revisionId })).revisionId, changed.revisionId);
    assert.equal(await count('detection_rule_settings'), 2);
    assert.deepEqual((await call('GET', '/detection-settings/revisions', 200)).items.map((r: Json) => [r.revisionId, r.threshold]), [[changed.revisionId, 7], [settings.revisionId, 5]]);

    const latestRequest = async (id: string): Promise<Json | null> => (await call('GET', `/honeypots/${id}/assessment-requests/latest`, 200)).request as Json | null;
    assert.equal(await latestRequest(ssh.instanceId), null);
    const requested = await call('POST', `/honeypots/${ssh.instanceId}/assessment-requests`, 202);
    assert.equal((await call('POST', `/honeypots/${ssh.instanceId}/assessment-requests`, 202)).requestId, requested.requestId);
    assert.equal((await call('GET', `/assessment-requests/${requested.requestId}`, 200)).state, 'pending');
    assert.equal((await latestRequest(ssh.instanceId))?.requestId, requested.requestId);
    assert.equal(await latestRequest(http.instanceId), null);
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}/assessments/latest`, 200)).report, null);
    const finish = async (status: 'Passed' | 'Failed'): Promise<string> => {
      const id = await assurance.start(ssh.instanceId, 60_000), at = new Date().toISOString();
      for (const checkId of ['health.honeypot-container', 'health.expected-services']) await assurance.record(id, { checkId, category: 'health', status, startedAt: at, endedAt: at, evidence: { a: 1 }, recommendation: null });
      await assurance.complete(id, status, 2);
      return id;
    };
    const first = await finish('Passed');
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}`, 200)).status, 'available');
    const second = await finish('Failed');
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}`, 200)).status, 'unavailable');
    assert.deepEqual((await call('GET', `/honeypots/${ssh.instanceId}/assessments?limit=1`, 200)).nextBefore, second);
    assert.equal((await call('GET', `/honeypots/${ssh.instanceId}/assessments?before=${second}`, 200)).items[0].assessmentId, first);
    assert.deepEqual((await call('GET', `/assessments/comparison?first=${second}&second=${first}`, 200)).checks.map((c: Json) => c.change), ['worsened', 'worsened']);
    assert.equal((await call('GET', `/assessments/${first}`, 200)).overallResult, 'Passed');
    await admin.query("UPDATE hia.assessments SET started_at = started_at - interval '3 days', completed_at = completed_at - interval '2 days'");
    assert.deepEqual(await call('GET', `/honeypots/${ssh.instanceId}`, 200).then((h) => [h.status, h.statusReason]), ['unknown', 'outdated']);

    // Sessions end by signing out, idling, reaching the absolute limit, or a password change.
    await call('POST', '/auth/sign-out', 204); cookie = `hia_session=${token}`; await call('GET', '/auth/session', 401);
    for (const expire of ["last_seen_at = clock_timestamp() - interval '31 minutes'", "created_at = created_at - interval '13 hours', expires_at = clock_timestamp() - interval '1 second'"]) {
      await signIn(); await call('GET', '/auth/session', 200);
      await admin.query(`UPDATE hia.web_sessions SET ${expire}`); await call('GET', '/auth/session', 401);
    }
    // Repeated background requests do not extend a session, and stop working when it ends.
    await signIn();
    await admin.query("UPDATE hia.web_sessions SET last_seen_at = clock_timestamp() - interval '29 minutes'");
    const seen = async (): Promise<string> => String((await admin.query('SELECT max(last_seen_at)::text AS at FROM hia.web_sessions')).rows[0].at), before = await seen();
    const background = async (): Promise<number> => (await fetch(`${url}/api/v1/honeypots/${ssh.instanceId}/assessment-requests/latest`, { headers: { cookie, 'x-background': '1' } })).status;
    assert.equal(await background(), 200); assert.equal(await seen(), before);
    await admin.query("UPDATE hia.web_sessions SET last_seen_at = clock_timestamp() - interval '31 minutes'");
    assert.equal(await background(), 401);
    await signIn(); assert.equal(await count('web_sessions'), 1); // Expired ones were removed.
    assert.equal(await users.changePassword('verifier', await hashPassword(`${PASSWORD}-2`)), true);
    await call('GET', '/auth/session', 401);
    await call('POST', '/auth/sign-in', 401, { username: 'verifier', password: PASSWORD });
    assert.ok(!JSON.stringify(log).includes(CAPTURED) && !JSON.stringify(log).includes(PASSWORD) && !JSON.stringify(log).includes(token));

    const denied = async (db: pg.Pool, sql: string): Promise<void> => { await assert.rejects(db.query(sql), (error: { code?: string }) => error.code === '42501', sql); };
    for (const sql of ["INSERT INTO hia.web_users(user_id,username,password_hash,role) VALUES (gen_random_uuid(),'x','x','administrator')", "UPDATE hia.web_users SET password_hash='x'", 'DELETE FROM hia.web_users',
      'UPDATE hia.web_sessions SET expires_at=now()', 'DELETE FROM hia.raw_events', 'UPDATE hia.normalized_events SET analysis_pending=false', 'INSERT INTO hia.raw_events DEFAULT VALUES', 'DELETE FROM hia.detection_alerts', 'INSERT INTO hia.detection_alerts DEFAULT VALUES',
      'UPDATE hia.detection_rule_settings SET threshold=2', 'INSERT INTO hia.detection_rule_settings(created_at) VALUES (now())', 'INSERT INTO hia.assessments DEFAULT VALUES', "UPDATE hia.assessments SET state='interrupted'", 'INSERT INTO hia.test_activities DEFAULT VALUES',
      'INSERT INTO hia.assessment_check_results DEFAULT VALUES', 'SELECT content FROM hia.quarantined_messages', 'CREATE TABLE hia.x()', 'CREATE TABLE public.x()']) await denied(web, sql);
    for (const sql of ['SELECT 1 FROM hia.web_users', 'SELECT 1 FROM hia.web_sessions', "INSERT INTO hia.web_users(username) VALUES ('x')"]) await denied(app, sql);
    console.log('Web API PostgreSQL verification passed.');
  } finally {
    listener.closeAllConnections(); listener.close();
    await Promise.all([admin.end(), app.end(), web.end()]);
  }
}
main().catch((error: unknown) => { console.error('Web API verification failed:', error instanceof Error ? error.message : 'unknown'); process.exitCode = 1; });
