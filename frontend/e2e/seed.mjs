// Fills an empty isolated database with synthetic data. verify_web.py runs it inside the backend image, never against the live database.
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from '/app/node_modules/pg/lib/index.js';
import { labInstances } from '/app/dist/modules/assurance/lab.js';
import { AssuranceRepository } from '/app/dist/modules/assurance/repository.js';
import { hashPassword } from '/app/dist/modules/auth/password.js';
import { UserRepository } from '/app/dist/modules/auth/repository.js';
import { AnalysisStore } from '/app/dist/modules/intelligence/automatic.js';
import { TestActivityRepository } from '/app/dist/modules/intelligence/test-activity.js';
import { NormalizingEventStore } from '/app/dist/modules/normalization/processor.js';

const pool = (user, file) => new pg.Pool({ host: 'postgres', database: 'hia', user, password: readFileSync(`/run/postgres/${file}`, 'utf8'), max: 2 });
const admin = pool('hia_admin', 'password'), app = pool('hia_app', 'app-password');
if ((await admin.query('SELECT (SELECT count(*) FROM hia.web_users) + (SELECT count(*) FROM hia.raw_events) AS n')).rows[0].n !== '0') throw new Error('Not an empty isolated database');
await new UserRepository(admin).create(process.env.TEST_USER, await hashPassword(process.env.TEST_PASSWORD));

const [cowrie, canary] = labInstances, assurance = new AssuranceRepository(app);
const third = { ...canary, instanceId: 'opencanary-synthetic', sourceId: 'opencanary-synthetic', name: 'Synthetic OpenCanary', managementMode: 'external' };
for (const instance of [cowrie, canary, third]) await assurance.register(instance);
// The second honeypot is never assessed, on purpose.
const assess = async (instance, results) => {
  const id = await assurance.start(instance.instanceId, 60_000), at = new Date().toISOString();
  for (const [checkId, status, evidence] of results) await assurance.record(id, { checkId, category: checkId.split('.')[0], status, startedAt: at, endedAt: at, evidence, recommendation: status === 'Passed' ? null : 'Check this setting.' });
  await assurance.complete(id, ['Failed', 'Warning', 'Not Assessed'].find((status) => results.some((result) => result[1] === status)) ?? 'Passed', results.length);
};
const checks = (over = {}) => ['health.honeypot-container', 'health.expected-services', 'configuration.resource-limits', 'pipeline.rabbitmq'].map((id) => [id, over[id] ?? 'Passed', { restartCount: 0, findings: ['Synthetic finding'] }]);
for (let n = 0; n < 22; n++) await assess(cowrie, checks(n === 3 ? { 'configuration.resource-limits': 'Failed' } : n === 5 ? { 'pipeline.rabbitmq': 'Not Assessed' } : {}));
await assess(third, checks({ 'configuration.resource-limits': 'Warning', 'pipeline.rabbitmq': 'Not Assessed' }));

const store = new NormalizingEventStore(app), now = Date.now();
const save = (instance, event, receivedAt = new Date()) => store.insert({ version: 1, eventId: randomUUID(), sourceId: instance.sourceId, sourceType: instance.honeypotType, receivedAt: new Date(receivedAt).toISOString(), rawEvent: JSON.stringify(event) });
const login = (time, ip, username, n) => save(cowrie, { eventid: 'cowrie.login.failed', timestamp: new Date(time).toISOString(), src_ip: ip, protocol: 'ssh', session: `s${n}`, username, password: 'synthetic-captured', message: `login attempt [${username}/synthetic-captured] failed` }, time > now ? undefined : time);
// Day 2 has only an event that cannot be normalized, so it is really zero. Day 3 has nothing, so it is not known.
const perDay = [9, 4, 0, 0, 7, 15];
await save(cowrie, { nothing: true }, now - 4 * 86_400_000);
for (const [day, count] of perDay.entries()) for (let n = 0; n < count; n++) {
  const time = now - (6 - day) * 86_400_000 - n * 600_000;
  if (n % 3) await login(time, `192.0.2.${n + 1}`, 'root', n);
  else await save(canary, { logtype: 3000, utc_time: new Date(time).toISOString().replace('T', ' ').replace('Z', '000'), src_host: `198.51.100.${n + 1}`, dst_port: 8080, logdata: { PATH: '/index.html', USERAGENT: 'synthetic' } }, time);
}
const HOSTILE = '<img src=x onerror="document.title=1"><script>window.pwned=1</script><a href="https://evil.example/">https://evil.example/</a>\u202Egpj.exe';
for (let burst = 0; burst < 3; burst++) for (let n = 0; n < 5; n++) await login(now + 1000 + n * 100, `203.0.113.${burst + 1}`, burst ? 'admin' : HOSTILE, `b${burst}`);
await save(cowrie, { eventid: 'cowrie.command.input', timestamp: new Date(now + 3000).toISOString(), src_ip: '203.0.113.1', protocol: 'ssh', session: 'long', input: 'x'.repeat(4000), message: `CMD: ${'x'.repeat(4000)}` });
const TEST_IP = '192.0.2.250', { marker } = await new TestActivityRepository(app).record({ purpose: 'experiment', instanceId: cowrie.instanceId, assessmentId: null, match: 'marker', seconds: 300 });
for (let n = 0; n < 2; n++) await login(now + 4000 + n, TEST_IP, marker, 'test');
const analysis = new AnalysisStore(app);
while (await analysis.processOne());

// Many more events for measuring speed, written directly because normalizing them one by one takes long.
const extra = Number(process.env.SEED_EVENTS ?? 0);
if (extra) {
  await admin.query(`WITH g AS (SELECT gen_random_uuid() AS id, n, n % 2 = 0 AS ssh, clock_timestamp() - n * interval '4 minutes' AS at FROM generate_series(1, $1::int) n),
    raw AS (INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
      SELECT id, CASE WHEN ssh THEN 'cowrie-lab' ELSE 'opencanary-lab' END, CASE WHEN ssh THEN 'cowrie' ELSE 'opencanary' END, at, 1, to_jsonb(repeat('x', 600)) FROM g RETURNING publication_id)
    SELECT count(*) FROM raw`, [extra]);
  await admin.query(`INSERT INTO hia.normalized_events(raw_event_id, original_event_type, category, occurred_at, source_ip, source_port, protocol, session_id, message, attributes, analysis_pending)
    SELECT r.publication_id, CASE WHEN r.honeypot_type = 'cowrie' THEN (ARRAY['cowrie.login.failed','cowrie.session.connect','cowrie.command.input'])[1 + n % 3] ELSE (ARRAY['3000','2000'])[1 + n % 2] END, 'other', r.received_at,
      '198.18.0.0'::inet + (n % 700), 40000, CASE WHEN r.honeypot_type = 'cowrie' THEN 'ssh' ELSE (ARRAY['http','ftp'])[1 + n % 2] END, CASE WHEN r.honeypot_type = 'cowrie' THEN 'session-' || (n / 5) END,
      'synthetic message ' || n, jsonb_build_object('username', 'user' || n % 50, 'password', 'synthetic', 'data', repeat('y', 300)), NULL
    FROM (SELECT *, row_number() OVER (ORDER BY received_at)::int AS n FROM hia.raw_events WHERE raw_event = to_jsonb(repeat('x', 600))) r`);
  for (let n = 0; n < 20; n++) await new TestActivityRepository(app).record({ purpose: 'experiment', instanceId: cowrie.instanceId, assessmentId: null, match: { address: '192.0.2.249' }, seconds: 60 });
  await admin.query('ANALYZE');
}

// What the pages must show, counted with simple queries that share nothing with the application's own.
const from = "date_trunc('day', now(), 'UTC') - interval '6 days'", time = 'COALESCE(n.occurred_at, r.received_at)', stored = 'hia.normalized_events n JOIN hia.raw_events r ON r.publication_id = n.raw_event_id';
const real = `n.source_ip IS DISTINCT FROM '${TEST_IP}'`, one = async (what, where) => Number((await admin.query(`SELECT ${what} AS n FROM ${stored} WHERE ${where}`)).rows[0].n);
const group = async (column) => Object.fromEntries((await admin.query(`SELECT ${column} AS value, count(*)::int AS n FROM ${stored} WHERE ${real} GROUP BY 1`)).rows.map(({ value, n }) => [value, n]));
console.log(JSON.stringify({ all: await one('count(*)', real), allWithTests: await one('count(*)', 'true'), addresses: await one('count(DISTINCT n.source_ip)', real), week: await one('count(*)', `${real} AND ${time} >= ${from}`),
  weekAddresses: await one('count(DISTINCT n.source_ip)', `${real} AND ${time} >= ${from}`), instances: await group('r.source_id'), eventTypes: await group('n.original_event_type'), services: await group('n.protocol'),
  address: await one('count(*)', "n.source_ip = '203.0.113.1'"), combined: await one('count(*)', "n.source_ip = '203.0.113.1' AND r.source_id = 'cowrie-lab' AND n.original_event_type = 'cowrie.login.failed' AND n.protocol = 'ssh'"),
  session: await one('count(*)', "n.session_id = 'sb1' AND r.source_id = 'cowrie-lab'"), alerts: Number((await admin.query('SELECT count(*) AS n FROM hia.detection_alerts')).rows[0].n) }));
await Promise.all([admin.end(), app.end()]);
