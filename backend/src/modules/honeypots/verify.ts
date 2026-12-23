import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { labInstances } from '../assurance/lab.js';
import { AssessmentRequestRepository } from '../assurance/management.js';
import { AssuranceRepository } from '../assurance/repository.js';
import { RetentionRepository } from '../retention/repository.js';
import { RetentionStore } from '../retention/worker.js';
import { HoneypotOperationRepository } from './operations.js';

const refused = (code: string) => ({ code });
const DENIED = { code: '42501' };

/** Honeypot requests and automatic deletion with the real restricted roles. It deletes events, so it runs only on an empty isolated database. */
async function main(): Promise<void> {
  const pool = (user: string, file: string): pg.Pool =>
    new pg.Pool({
      host: 'postgres',
      database: 'hia',
      user,
      password: readFileSync(`/run/postgres/${file}`, 'utf8').trim(),
      max: 3,
    });
  const admin = pool('hia_admin', 'password'),
    app = pool('hia_app', 'app-password'),
    web = pool('hia_web', 'web-password');
  const count = async (table: string, where = 'true'): Promise<number> =>
    (await admin.query(`SELECT count(*)::int AS n FROM hia.${table} WHERE ${where}`)).rows[0].n as number;
  if ((await count('raw_events')) || (await count('honeypot_instances')))
    throw new Error('Not an empty isolated database');
  const site = new HoneypotOperationRepository(web),
    runner = new HoneypotOperationRepository(app),
    registry = new AssuranceRepository(app),
    requests = new AssessmentRequestRepository(app);
  for (const instance of labInstances) assert.equal(await registry.register(instance), 'registered');

  // Stop and start.
  await assert.rejects(site.request('unknown', 'stop'), refused('not_found'));
  await admin.query(
    "UPDATE hia.honeypot_instances SET management_mode = 'external' WHERE instance_id = 'opencanary-lab'",
  );
  await assert.rejects(site.request('opencanary-lab', 'stop'), refused('not_found'), 'the runner cannot control it');
  await admin.query(
    "UPDATE hia.honeypot_instances SET management_mode = 'managed' WHERE instance_id = 'opencanary-lab'",
  );
  const both = await Promise.allSettled([site.request('cowrie-lab', 'stop'), site.request('cowrie-lab', 'remove')]);
  assert.deepEqual(both.map(({ status }) => status).sort(), ['fulfilled', 'rejected'], 'two people ask at once');
  await admin.query('DELETE FROM hia.honeypot_operations');
  const stop = await site.request('cowrie-lab', 'stop');
  assert.equal(stop.state, 'pending');
  const [first, second] = await Promise.all([runner.claim(), new HoneypotOperationRepository(app).claim()]),
    claimed = first ?? second;
  assert.ok(claimed && !(first && second), 'only one runner takes it');
  assert.deepEqual(
    { ...claimed, operationId: stop.operationId },
    { operationId: stop.operationId, action: 'stop', template: null, instance: labInstances[0] },
  );
  await requests.create('cowrie-lab');
  assert.equal(await requests.claim(['cowrie-lab'], 60_000), null, 'no assessment during an operation');
  await runner.finish(stop.operationId, null);
  await assert.rejects(runner.finish(stop.operationId, null), refused('not_running'));
  const assessing = await requests.claim(['cowrie-lab'], 60_000);
  assert.ok(assessing);
  await site.request('cowrie-lab', 'start');
  assert.equal(await runner.claim(), null, 'waits for the assessment');
  await registry.interrupt(assessing.assessmentId);
  const start = await runner.claim();
  assert.equal(start?.action, 'start');
  await runner.finish(start!.operationId, 'not_ready');
  const after = (await site.registered()).find(({ instanceId }) => instanceId === 'cowrie-lab')!;
  assert.deepEqual(
    [after.last?.action, after.latest?.action, after.latest?.state, after.latest?.reason],
    ['stop', 'start', 'failed', 'not_ready'],
    'a failed start leaves it stopped',
  );

  // A request nobody carries out, and a runner that disappears.
  const forgotten = await site.request('cowrie-lab', 'start');
  await admin.query(
    "UPDATE hia.honeypot_operations SET requested_at = requested_at - interval '1 hour', expires_at = expires_at - interval '1 hour' WHERE operation_id = $1",
    [forgotten.operationId],
  );
  assert.equal(
    (await site.list(20)).find(({ operationId }) => operationId === forgotten.operationId)!.state,
    'expired',
  );
  assert.equal(await runner.claim(), null);
  const lost = await site.request('cowrie-lab', 'start');
  await runner.claim();
  await admin.query(
    "UPDATE hia.honeypot_operations SET claimed_at = claimed_at - interval '1 hour' WHERE operation_id = $1",
    [lost.operationId],
  );
  assert.deepEqual(
    (await site.list(1)).map(({ state, reason }) => [state, reason]),
    [['failed', 'interrupted']],
  );
  await site.request('cowrie-lab', 'start');
  const again = await runner.claim();
  assert.equal(again?.action, 'start');
  await runner.finish(again!.operationId, null);

  // Create up to the limit, then remove.
  const create = async (template: string, name: string, reason: string | null = null): Promise<string> => {
    const { instanceId } = await site.create(template, name),
      c = await runner.claim();
    assert.equal(c?.instance.instanceId, instanceId);
    await runner.finish(c!.operationId, reason);
    return instanceId;
  };
  assert.equal(
    await registry.find(await create('ssh-server', 'Broken', 'start_failed')),
    null,
    'a failed creation registers nothing',
  );
  await assert.rejects(site.create('ssh-server', labInstances[0]!.name.toUpperCase()), refused('name_in_use'));
  const parallel = await Promise.allSettled([site.create('ssh-server', 'A'), site.create('web-server', 'B')]);
  assert.deepEqual(parallel.map(({ status }) => status).sort(), ['fulfilled', 'rejected']);
  await runner.finish((await runner.claim())!.operationId, null);
  const files = await create('file-server', 'Files');
  await assert.rejects(site.create('web-server', 'One too many'), refused('honeypot_limit_reached'));
  assert.equal((await registry.list()).length, 4);
  await requests.create(files);
  await site.request(files, 'remove');
  await runner.finish((await runner.claim())!.operationId, null);
  assert.equal((await registry.list()).length, 3);
  assert.equal((await registry.find(files))?.name, 'Files');
  assert.equal(await registry.isRemoved(files), true);
  assert.equal(await requests.claim([files], 60_000), null, 'its waiting assessment is gone');
  await assert.rejects(site.request(files, 'start'), refused('not_found'));
  await create('file-server', 'Files');
  await site.request('cowrie-lab', 'remove');
  await runner.finish((await runner.claim())!.operationId, null);
  assert.equal(await registry.register(labInstances[0]!), 'registered');
  assert.equal(await registry.isRemoved('cowrie-lab'), false);

  // The website can ask, but cannot say that something was done.
  await site.request('cowrie-lab', 'stop');
  for (const sql of [
    'UPDATE hia.honeypot_operations SET finished_at = now()',
    'UPDATE hia.honeypot_instances SET removed_at = now()',
    "INSERT INTO hia.honeypot_operations (operation_id, instance_id, action, expires_at, state) VALUES (gen_random_uuid(), 'x', 'stop', now() + interval '1 hour', 'succeeded')",
    'DELETE FROM hia.honeypot_operations',
    'SELECT hia.delete_old_events(1)',
    'DELETE FROM hia.raw_events',
    'UPDATE hia.retention_settings SET keep_days = 30',
    'INSERT INTO hia.retention_runs (run_id) VALUES (gen_random_uuid())',
  ])
    await assert.rejects(web.query(sql), DENIED, sql);
  await assert.rejects(web.query("UPDATE hia.honeypot_operations SET state = 'succeeded' WHERE state = 'pending'"), {
    code: '23514',
  });
  for (const sql of [
    'DELETE FROM hia.raw_events',
    'DELETE FROM hia.normalized_events',
    'INSERT INTO hia.retention_settings (revision_id, keep_days) VALUES (gen_random_uuid(), 30)',
    "INSERT INTO hia.honeypot_operations (operation_id, instance_id, action, expires_at) VALUES (gen_random_uuid(), 'x', 'stop', now() + interval '1 hour')",
  ])
    await assert.rejects(app.query(sql), DENIED, sql);

  // Automatic deletion. Each age has a plain event, one that supports an alert, one that waits for analysis and one that could not be normalized.
  const kinds = ['plain', 'evidence', 'waiting', 'failed', 'raw'] as const,
    ids = new Map<string, string>();
  const revision = (await admin.query('SELECT revision_id FROM hia.detection_rule_settings LIMIT 1')).rows[0]
    .revision_id as string;
  for (const age of [1, 29, 31, 100, 400])
    for (const kind of kinds) {
      const id = randomUUID();
      ids.set(`${age} ${kind}`, id);
      await admin.query(
        "INSERT INTO hia.raw_events (publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event) VALUES ($1, 'cowrie-lab', 'cowrie', now() - make_interval(days => $2), 1, '\"{}\"')",
        [id, age],
      );
      if (kind === 'failed')
        await admin.query(
          "INSERT INTO hia.normalization_failures (raw_event_id, outcome, reason) VALUES ($1, 'malformed', 'invalid_cowrie_event')",
          [id],
        );
      if (kind === 'failed' || kind === 'raw') continue;
      await admin.query(
        "INSERT INTO hia.normalized_events (raw_event_id, category, attributes, analysis_pending) VALUES ($1, 'other', '{}', $2)",
        [id, kind === 'waiting'],
      );
      await admin.query(
        "INSERT INTO hia.analysis_events (raw_event_id, rule_revision_id, source_id, source_ip, analysis_time) VALUES ($1, $2, 'cowrie-lab', '192.0.2.1', now())",
        [id, revision],
      );
      if (kind !== 'evidence') continue;
      const alert = randomUUID();
      await admin.query(
        `INSERT INTO hia.detection_alerts (alert_id, rule_revision_id, rule_key, scope, threshold, window_seconds, severity, observed_from, observed_to, source_id, honeypot_type, source_ip, evidence_ids, description)
      VALUES ($1, $2, 'login_accepted', 'all', 1, 60, 'high', now(), now(), 'cowrie-lab', 'cowrie', '192.0.2.1', ARRAY[$3::uuid], 'x')`,
        [alert, revision, id],
      );
      await admin.query(
        'INSERT INTO hia.detection_alert_evidence (alert_id, raw_event_id, position) VALUES ($1, $2, 1)',
        [alert, id],
      );
    }
  const settings = new RetentionRepository(web),
    store = new RetentionStore(app);
  const left = async (): Promise<string[]> => {
    const stored = new Set(
      (await admin.query('SELECT publication_id::text AS id FROM hia.raw_events')).rows.map(({ id }) => id as string),
    );
    return [...ids].filter(([, id]) => stored.has(id)).map(([key]) => key);
  };
  const clear = async (): Promise<number> => {
    const run = await store.begin();
    assert.ok(run);
    let total = 0,
      batch;
    while ((batch = await store.deleteBatch(run))) total += batch;
    return total;
  };
  const forever = await settings.current();
  assert.equal(forever.keepDays, null, 'events are kept forever until somebody chooses otherwise');
  assert.equal(await store.begin(), null);
  assert.equal((await app.query('SELECT hia.delete_old_events(5000) AS n')).rows[0].n, 0);
  assert.equal((await left()).length, 25);
  assert.deepEqual(await settings.preview(), {
    stored: 25,
    protected: 5,
    options: [
      { keepDays: 30, events: 9 },
      { keepDays: 90, events: 6 },
      { keepDays: 180, events: 3 },
      { keepDays: 365, events: 3 },
    ],
  });
  assert.equal(await settings.update(randomUUID(), 30), null, 'somebody changed it first');
  const half = (await settings.update(forever.revisionId, 180))!;
  assert.equal(await clear(), 3);
  assert.deepEqual(
    (await left()).filter((key) => key.startsWith('400')),
    ['400 evidence', '400 waiting'],
  );
  assert.equal(await store.begin(), null, 'once a day');
  const month = (await settings.update(half.revisionId, 30))!;
  assert.equal(await clear(), 6, 'a new setting applies at once');
  assert.deepEqual((await settings.lastRun())!.deleted, 6);
  assert.deepEqual(
    await left(),
    [...ids.keys()].filter((key) => /^(1|29) /.test(key) || /evidence|waiting/.test(key)),
  );
  for (const table of ['normalized_events', 'analysis_events']) assert.equal(await count(table), 12, table);
  assert.equal(await count('normalization_failures'), 2);
  assert.equal(await count('detection_alerts'), 5);
  assert.equal(await count('detection_alert_evidence'), 5);
  await admin.query("UPDATE hia.retention_runs SET started_at = started_at - interval '25 hours'");
  await admin.query('UPDATE hia.normalized_events SET analysis_pending = false');
  assert.equal(await clear(), 3, 'the next day, events that waited are analysed and go too');
  assert.equal((await settings.update(month.revisionId, null))!.keepDays, null);
  await admin.query("UPDATE hia.retention_runs SET started_at = started_at - interval '25 hours'");
  assert.equal(await store.begin(), null, 'switched off');
  for (const batch of [0, 5001, null]) await assert.rejects(app.query('SELECT hia.delete_old_events($1)', [batch]));
  await Promise.all([admin.end(), app.end(), web.end()]);
  console.log('PASS: honeypot requests and automatic deletion.');
}
main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
