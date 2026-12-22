// Fills an empty isolated database with synthetic data. verify_web.py runs it inside the backend image, never against the live database.
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from '/app/node_modules/pg/lib/index.js';
import { labInstances } from '/app/dist/modules/assurance/lab.js';
import { AssuranceRepository } from '/app/dist/modules/assurance/repository.js';
import { hashPassword } from '/app/dist/modules/auth/password.js';
import { UserRepository } from '/app/dist/modules/auth/repository.js';
import { AnalysisStore } from '/app/dist/modules/intelligence/automatic.js';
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
const save = (instance, event) => store.insert({ version: 1, eventId: randomUUID(), sourceId: instance.sourceId, sourceType: instance.honeypotType, receivedAt: new Date().toISOString(), rawEvent: JSON.stringify(event) });
const login = (time, ip, username, n) => save(cowrie, { eventid: 'cowrie.login.failed', timestamp: new Date(time).toISOString(), src_ip: ip, protocol: 'ssh', session: `s${n}`, username, password: 'synthetic-captured', message: `login attempt [${username}/synthetic-captured] failed` });
const perDay = [9, 4, 12, 0, 7, 15];
for (const [day, count] of perDay.entries()) for (let n = 0; n < count; n++) {
  const time = now - (6 - day) * 86_400_000 - n * 600_000;
  if (n % 3) await login(time, `192.0.2.${n + 1}`, 'root', n);
  else await save(canary, { logtype: 3000, utc_time: new Date(time).toISOString().replace('T', ' ').replace('Z', '000'), src_host: `198.51.100.${n + 1}`, dst_port: 8080, logdata: { PATH: '/index.html', USERAGENT: 'synthetic' } });
}
const HOSTILE = '<img src=x onerror="document.title=1"><script>window.pwned=1</script><a href="https://evil.example/">https://evil.example/</a>\u202Egpj.exe';
for (let burst = 0; burst < 3; burst++) for (let n = 0; n < 5; n++) await login(now + 1000 + n * 100, `203.0.113.${burst + 1}`, burst ? 'admin' : HOSTILE, `b${burst}`);
await save(cowrie, { eventid: 'cowrie.command.input', timestamp: new Date(now + 3000).toISOString(), src_ip: '203.0.113.1', protocol: 'ssh', session: 'long', input: 'x'.repeat(4000), message: `CMD: ${'x'.repeat(4000)}` });
const analysis = new AnalysisStore(app);
while (await analysis.processOne());
await Promise.all([admin.end(), app.end()]);
