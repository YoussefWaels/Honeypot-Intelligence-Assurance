import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { createRuleRevision, evaluateInTransaction } from './detection.js';

async function main(): Promise<void> {
  const client = new pg.Client({
    host: 'postgres',
    database: 'hia',
    user: 'hia_app',
    password: readFileSync('/run/postgres/app-password', 'utf8').trim(),
  });
  await client.connect();
  try {
    await client.query('BEGIN');
    const instance = `rule-test-${randomUUID()}`;
    const canary = `rule-canary-${randomUUID()}`;
    const defaults = await client.query(
      "SELECT enabled, threshold, window_seconds FROM hia.detection_rule_settings WHERE revision_id='00000000-0000-4000-8000-000000000001'",
    );
    assert.deepEqual(defaults.rows[0], { enabled: true, threshold: 5, window_seconds: 60 });
    const add = async (
      type: string,
      ip: string | null,
      second: number,
      sourceId = instance,
      honeypotType = 'cowrie',
    ): Promise<string> => {
      const id = randomUUID();
      const received = `2032-01-01T00:00:${String(second).padStart(2, '0')}Z`;
      await client.query(
        `INSERT INTO hia.raw_events (publication_id,source_id,honeypot_type,received_at,envelope_version,raw_event)
        VALUES ($1,$2,$3,$4,1,'"fixture"'::jsonb)`,
        [id, sourceId, honeypotType, received],
      );
      await client.query(
        `INSERT INTO hia.normalized_events(raw_event_id,original_event_type,category,source_ip,attributes)
        VALUES ($1,$2,'authentication',$3,'{}'::jsonb)`,
        [id, type, ip],
      );
      return id;
    };
    const filters = {
      scope: 'all' as const,
      from: '2032-01-01T00:00:00Z',
      to: '2032-01-01T00:01:00Z',
      instanceIds: [instance, canary, 'stage65-broker-synthetic'],
    };
    const id = await createRuleRevision(client, { enabled: true, threshold: 5, windowSeconds: 60 });
    const disabled = await createRuleRevision(client, { enabled: false, threshold: 5, windowSeconds: 60 });
    const evidence: string[] = [];
    for (let i = 0; i < 4; i++) evidence.push(await add('cowrie.login.failed', '192.0.2.10', i));
    for (const type of ['cowrie.login.success', '3001', '2000', 'cowrie.login.unknown'])
      await add(type, '192.0.2.10', 5);
    for (let i = 0; i < 5; i++)
      await add(i === 0 ? 'cowrie.login.failed' : '3001', '192.0.2.10', i, canary, 'opencanary');
    await add('cowrie.login.failed', null, 6);
    await add('cowrie.login.failed', '192.0.2.11', 6);
    await add('cowrie.login.failed', '192.0.2.10', 6, 'stage65-broker-synthetic');
    assert.equal((await evaluateInTransaction(client, { revisionId: id, filters })).candidateCount, 0);
    evidence.push(await add('cowrie.login.failed', '192.0.2.10', 7));
    assert.deepEqual(await evaluateInTransaction(client, { revisionId: disabled, filters }), {
      createdAlertIds: [],
      candidateCount: 0,
    });
    const result = await evaluateInTransaction(client, { revisionId: id, filters });
    assert.equal(result.candidateCount, 1);
    assert.equal(result.createdAlertIds.length, 1);
    const alertId = result.createdAlertIds[0]!;
    const alert = await client.query(
      `SELECT rule_revision_id::text, scope, threshold, window_seconds, severity,
      host(source_ip) AS ip, source_id, evidence_ids::text[] AS evidence, description FROM hia.detection_alerts WHERE alert_id=$1`,
      [alertId],
    );
    assert.equal(alert.rows[0].rule_revision_id, id);
    assert.equal(alert.rows[0].scope, 'all');
    assert.equal(alert.rows[0].threshold, 5);
    assert.equal(alert.rows[0].window_seconds, 60);
    assert.equal(alert.rows[0].severity, 'medium');
    assert.equal(alert.rows[0].ip, '192.0.2.10');
    assert.equal(alert.rows[0].source_id, instance);
    assert.deepEqual(alert.rows[0].evidence, evidence);
    assert.ok(!alert.rows[0].description.includes('fixture'));
    const links = await client.query(
      'SELECT raw_event_id::text FROM hia.detection_alert_evidence WHERE alert_id=$1 ORDER BY position',
      [alertId],
    );
    assert.deepEqual(
      links.rows.map((row) => row.raw_event_id),
      evidence,
    );
    const repeat = await evaluateInTransaction(client, { revisionId: id, filters });
    assert.deepEqual(repeat, { candidateCount: 1, createdAlertIds: [] });
    const sameSettings = await createRuleRevision(client, { enabled: true, threshold: 5, windowSeconds: 60 });
    assert.deepEqual(await evaluateInTransaction(client, { revisionId: sameSettings, filters }), {
      candidateCount: 1,
      createdAlertIds: [],
    });
    const scoped = await evaluateInTransaction(client, {
      revisionId: id,
      filters: { ...filters, scope: 'exclude-known-test' },
    });
    assert.equal(scoped.createdAlertIds.length, 1);
    const scope = await client.query('SELECT scope FROM hia.detection_alerts WHERE alert_id = $1', [
      scoped.createdAlertIds[0],
    ]);
    assert.equal(scope.rows[0].scope, 'exclude-known-test');
    for (let i = 0; i < 4; i++) await add('cowrie.login.failed', '192.0.2.10', 8 + i, 'stage65-broker-synthetic');
    assert.equal(
      (await evaluateInTransaction(client, { revisionId: id, filters: { ...filters, scope: 'exclude-known-test' } }))
        .candidateCount,
      1,
    );
    assert.equal((await evaluateInTransaction(client, { revisionId: id, filters })).candidateCount, 2);
    await client.query('SAVEPOINT settings_test');
    await assert.rejects(
      client.query(
        "INSERT INTO hia.detection_rule_settings(revision_id,rule_key,enabled,threshold,window_seconds) VALUES ($1,'repeated_failed_authentication',true,0,60)",
        [randomUUID()],
      ),
    );
    await client.query('ROLLBACK TO SAVEPOINT settings_test');
    await client.query('SAVEPOINT integrity_test');
    await assert.rejects(
      client.query('INSERT INTO hia.detection_alert_evidence(alert_id, raw_event_id, position) VALUES ($1,$2,999)', [
        alertId,
        randomUUID(),
      ]),
    );
    await client.query('ROLLBACK TO SAVEPOINT integrity_test');
    await client.query('SAVEPOINT permission_test');
    await assert.rejects(
      client.query('UPDATE hia.detection_alerts SET severity=severity WHERE alert_id=$1', [alertId]),
    );
    await client.query('ROLLBACK TO SAVEPOINT permission_test');
    console.log('Detection PostgreSQL verification passed; synthetic transaction rolled back.');
  } finally {
    await client.query('ROLLBACK');
    await client.end();
  }
}
main().catch(() => {
  console.error('Detection PostgreSQL verification failed.');
  process.exitCode = 1;
});
