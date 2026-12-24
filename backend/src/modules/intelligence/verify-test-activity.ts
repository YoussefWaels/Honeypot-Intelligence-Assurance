import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { labInstances } from '../assurance/lab.js';
import { AssuranceRepository } from '../assurance/repository.js';
import { NormalizingEventStore } from '../normalization/processor.js';
import { processOneInTransaction } from './automatic.js';
import { CorrelationRepository } from './correlation.js';
import { IntelligenceRepository } from './repository.js';
import { TestActivityRepository } from './test-activity.js';

/** Uses the restricted application role in one transaction, which is rolled back. */
async function main(): Promise<void> {
  const client = new pg.Client({
    host: 'postgres',
    database: 'hia',
    user: 'hia_app',
    password: readFileSync('/run/postgres/app-password', 'utf8').trim(),
  });
  await client.connect();
  const pool = client as unknown as pg.Pool;
  const denied = async (sql: string, code: string, values: unknown[] = []): Promise<void> => {
    await client.query('SAVEPOINT denied');
    await assert.rejects(client.query(sql, values), (error: { code?: string }) => error.code === code, sql);
    await client.query('ROLLBACK TO SAVEPOINT denied');
  };
  try {
    await client.query('BEGIN');
    const suffix = randomUUID().slice(0, 8);
    const assurance = new AssuranceRepository(pool),
      activities = new TestActivityRepository(pool);
    const [ssh, web] = labInstances.map((lab, i) => ({
      ...lab,
      instanceId: `verify-${i}-${suffix}`,
      sourceId: `verify-source-${i}-${suffix}`,
    })) as [(typeof labInstances)[0], (typeof labInstances)[0]];
    for (const instance of [ssh, web]) await assurance.register(instance);
    const assessmentId = await assurance.start(ssh.instanceId, 600_000);
    const probe = await activities.record({
      purpose: 'service-probe',
      instanceId: ssh.instanceId,
      assessmentId,
      match: { address: '192.0.2.20' },
      seconds: 90,
    });
    const test = await activities.record({
      purpose: 'controlled-interaction',
      instanceId: ssh.instanceId,
      assessmentId,
      match: 'marker',
      seconds: 60,
    });
    const experiment = await activities.record({
      purpose: 'experiment',
      instanceId: web.instanceId,
      assessmentId: null,
      match: 'marker',
      seconds: 60,
    });
    assert.deepEqual(await activities.find(test.activityId), test);
    assert.match(test.marker!, /^hia-test-[0-9a-f]{32}$/);
    assert.equal(probe.marker, null);
    assert.equal(probe.address, '192.0.2.20');

    // The processor manages its own transactions; savepoints stand in for them here.
    const nested = {
      query: (sql: string, values?: unknown[]) =>
        client.query(
          (
            {
              BEGIN: 'SAVEPOINT store',
              COMMIT: 'RELEASE SAVEPOINT store',
              ROLLBACK: 'ROLLBACK TO SAVEPOINT store',
            } as Record<string, string>
          )[sql] ?? sql,
          values,
        ),
      release: () => {},
    };
    const store = new NormalizingEventStore({ connect: async () => nested } as unknown as pg.Pool);
    const start = Date.parse(test.startsAt);
    const at = (seconds: number): string => new Date(start + seconds * 1000).toISOString();
    const save = async (instance: typeof ssh, event: Record<string, unknown>): Promise<string> => {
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
    const login = (
      ip: string,
      session: string,
      username: string,
      seconds: number,
      eventid = 'cowrie.login.failed',
    ) => ({ eventid, timestamp: at(seconds), src_ip: ip, session, username });
    const web1 = (ip: string, agent: string, seconds: number) => ({
      logtype: 3000,
      src_host: ip,
      utc_time: at(seconds).replace('T', ' ').replace('Z', '000'),
      logdata: { USERAGENT: agent },
    });

    const tests = [
      await save(ssh, { eventid: 'cowrie.session.connect', timestamp: at(1), src_ip: '192.0.2.10', session: 'test' }),
      await save(ssh, login('192.0.2.10', 'test', test.marker!, 2)),
      await save(ssh, { eventid: 'cowrie.session.closed', timestamp: at(3), src_ip: '192.0.2.10', session: 'test' }),
      await save(ssh, { eventid: 'cowrie.session.connect', timestamp: at(4), src_ip: '192.0.2.20', session: 'probe' }),
      await save(web, web1('192.0.2.10', experiment.marker!, 2)),
    ];
    const failures: string[] = [];
    for (let n = 0; n < 5; n++) failures.push(await save(ssh, login('192.0.2.10', `real-${n}`, 'root', 5 + n)));
    const operational = [
      // A real client failing repeatedly during the test, from the test client's own address but another session.
      ...failures,
      await save(ssh, login('192.0.2.30', 'test', 'root', 5)), // the same session ID from another address
      await save(ssh, login('192.0.2.31', 'guess', `x${test.marker}`, 5)), // only contains the marker
      await save(ssh, login('192.0.2.32', 'late', test.marker!, 61)), // after the label expired
      await save(ssh, login('192.0.2.33', 'early', test.marker!, -5)), // before it started
      await save(ssh, {
        eventid: 'cowrie.session.connect',
        timestamp: at(95),
        src_ip: '192.0.2.20',
        session: 'reused',
      }), // the probe address, reused later
      await save(web, web1('192.0.2.10', test.marker!, 5)), // a marker recorded for another instance
      await save(web, web1('192.0.2.20', 'browser', 5)), // the probe address on another instance
    ];
    const filter = { instanceIds: [ssh.sourceId, web.sourceId] };
    const intelligence = new IntelligenceRepository(pool);
    assert.equal(
      (await intelligence.statistics({ ...filter, scope: 'all' })).total,
      String(tests.length + operational.length),
    );
    assert.equal(
      (await intelligence.statistics({ ...filter, scope: 'exclude-known-test' })).total,
      String(operational.length),
    );

    const correlated = async (scope: 'all' | 'exclude-known-test'): Promise<string[]> =>
      (
        await new CorrelationRepository(pool).correlate({
          filters: { ...filter, scope, from: at(-60), to: at(120) },
          windowSeconds: 300,
        })
      ).correlations.flatMap((c) => c.evidence.map((e) => e.publicationId));
    const included = await correlated('all'),
      excluded = await correlated('exclude-known-test');
    for (const id of tests) {
      assert.ok(included.includes(id));
      assert.ok(!excluded.includes(id));
    }
    assert.ok(operational.slice(0, 5).every((id) => excluded.includes(id)));

    let remaining = 1000;
    const pending = async (): Promise<number> =>
      (
        await client.query(
          'SELECT count(*)::int AS n FROM hia.normalized_events WHERE analysis_pending AND raw_event_id = ANY($1::uuid[])',
          [[...tests, ...operational]],
        )
      ).rows[0].n as number;
    while (await pending()) {
      assert.ok(remaining-- > 0 && (await processOneInTransaction(client as unknown as pg.PoolClient)));
    }
    const alerts = await client.query(
      'SELECT host(source_ip) AS ip, evidence_ids::text[] AS ids FROM hia.detection_alerts WHERE source_id = $1',
      [ssh.sourceId],
    );
    assert.equal(alerts.rows.length, 1);
    assert.equal(alerts.rows[0].ip, '192.0.2.10');
    assert.deepEqual([...alerts.rows[0].ids].sort(), operational.slice(0, 5).sort());
    assert.equal(
      (
        await client.query('SELECT count(*)::int AS n FROM hia.analysis_events WHERE raw_event_id = ANY($1::uuid[])', [
          tests,
        ])
      ).rows[0].n,
      0,
    );

    await assert.rejects(
      activities.record({
        purpose: 'service-probe',
        instanceId: web.instanceId,
        assessmentId,
        match: 'marker',
        seconds: 5,
      }),
      /not running/,
    );
    await assurance.interrupt(assessmentId);
    await assert.rejects(
      activities.record({
        purpose: 'service-probe',
        instanceId: ssh.instanceId,
        assessmentId,
        match: 'marker',
        seconds: 5,
      }),
      /not running/,
    );
    const insert =
      'INSERT INTO hia.test_activities(activity_id,purpose,instance_id,assessment_id,marker,source_ip,ends_at) VALUES (gen_random_uuid(),$1,$2,NULL,$3,$4,clock_timestamp()+$5::interval)';
    const marker = `hia-test-${'0'.repeat(32)}`;
    await denied(insert, '23503', ['experiment', `missing-${suffix}`, marker, null, '1 minute']);
    await denied(insert, '23514', ['service-probe', ssh.instanceId, marker, null, '1 minute']);
    await denied(insert, '23514', ['experiment', ssh.instanceId, marker, null, '11 minutes']);
    await denied(insert, '23514', ['experiment', ssh.instanceId, 'guessable', null, '1 minute']);
    await denied(insert, '23514', ['experiment', ssh.instanceId, null, null, '1 minute']);
    await denied(insert, '23505', ['experiment', ssh.instanceId, test.marker, null, '1 minute']);
    for (const sql of [
      'UPDATE hia.test_activities SET ends_at = now()',
      'DELETE FROM hia.test_activities',
      "INSERT INTO hia.test_activities(activity_id,purpose,instance_id,marker,starts_at,ends_at) VALUES (gen_random_uuid(),'experiment','x','x',now(),now())",
    ])
      await denied(sql, '42501');
    console.log('Test activity PostgreSQL verification passed; synthetic transaction rolled back.');
  } finally {
    await client.query('ROLLBACK').catch(() => {});
    await client.end();
  }
}
main().catch((error: unknown) => {
  console.error('Test activity PostgreSQL verification failed.', error instanceof Error ? error.message : '');
  process.exitCode = 1;
});
