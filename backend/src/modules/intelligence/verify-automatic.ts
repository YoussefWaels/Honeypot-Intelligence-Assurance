import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { createRuleRevision } from './detection.js';
import { processOneInTransaction } from './automatic.js';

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
    const source = `automatic-test-${randomUUID()}`;
    const revision = await createRuleRevision(client, { enabled: true, threshold: 3, windowSeconds: 60 });
    const base = Date.parse('2020-01-01T00:00:00Z');
    const add = async (
      seconds: number,
      instance = source,
      ip: string | null = '192.0.2.25',
      type = 'cowrie.login.failed',
      received = new Date().toISOString(),
    ) => {
      const id = randomUUID();
      await client.query(
        `INSERT INTO hia.raw_events(publication_id,source_id,honeypot_type,received_at,envelope_version,raw_event)
        VALUES($1,$2,'cowrie',$3,1,'"fixture"'::jsonb)`,
        [id, instance, received],
      );
      await client.query(
        `INSERT INTO hia.normalized_events(raw_event_id,original_event_type,category,occurred_at,source_ip,attributes)
        VALUES($1,$2,'authentication',$3,$4,'{}')`,
        [id, type, new Date(base + seconds * 1000).toISOString(), ip],
      );
      return id;
    };
    const process = async (id: string) => {
      for (let i = 0; i < 500; i++) {
        const pending = await client.query('SELECT analysis_pending FROM hia.normalized_events WHERE raw_event_id=$1', [
          id,
        ]);
        if (!pending.rows[0].analysis_pending) return;
        assert.equal(await processOneInTransaction(client), true);
      }
      throw new Error('Synthetic pending event not reached');
    };
    const count = async () =>
      Number(
        (
          await client.query(
            "SELECT count(*) FROM hia.detection_alerts WHERE rule_key='repeated_failed_authentication' AND source_id=$1",
            [source],
          )
        ).rows[0].count,
      );
    const event = async (
      seconds: number,
      instance = source,
      ip: string | null = '192.0.2.25',
      type = 'cowrie.login.failed',
      received?: string,
    ) => {
      const id = await add(seconds, instance, ip, type, received);
      await process(id);
      return id;
    };
    await event(0);
    await event(59);
    await event(60);
    assert.equal(await count(), 0); // The event at exactly -60 seconds is excluded.
    const crossing = await add(61);
    await client.query('SAVEPOINT interrupted_analysis');
    await process(crossing);
    assert.equal(await count(), 1);
    await client.query('ROLLBACK TO SAVEPOINT interrupted_analysis');
    assert.equal(
      (await client.query('SELECT analysis_pending FROM hia.normalized_events WHERE raw_event_id=$1', [crossing]))
        .rows[0].analysis_pending,
      true,
    );
    assert.equal(await count(), 0);
    await process(crossing);
    assert.equal(await count(), 1); // Rolling window catches activity across the old anchored boundary.
    await event(62);
    await event(63);
    await event(10); // Further attempts and late arrival are suppressed.
    assert.equal(await count(), 1);
    const alert = await client.query(
      `SELECT a.alert_id, a.rule_revision_id::text AS revision, a.scope, a.evidence_ids::text[] AS ids,
      (SELECT array_agg(raw_event_id::text ORDER BY position) FROM hia.detection_alert_evidence WHERE alert_id=a.alert_id) AS links
      FROM hia.detection_alerts a WHERE a.rule_key='repeated_failed_authentication' AND a.source_id=$1`,
      [source],
    );
    assert.equal(alert.rows[0].revision, revision);
    assert.equal(alert.rows[0].scope, 'exclude-known-test');
    assert.deepEqual(alert.rows[0].ids, alert.rows[0].links);
    assert.ok(alert.rows[0].ids.includes(crossing));
    // Reprocessing sees durable completed progress, including after reconstructing the store.
    assert.equal(
      (await client.query('SELECT analysis_pending FROM hia.normalized_events WHERE raw_event_id=$1', [crossing]))
        .rows[0].analysis_pending,
      false,
    );
    await process(crossing);
    assert.equal(await count(), 1);
    await event(123);
    await event(124);
    await event(125);
    assert.equal(await count(), 2); // A full quiet interval starts a new detection instance.
    const synthetic = await event(1, 'stage65-broker-synthetic');
    assert.equal(
      (await client.query('SELECT count(*) FROM hia.analysis_events WHERE raw_event_id=$1', [synthetic])).rows[0].count,
      '0',
    );
    const noIp = await event(1, source, null);
    const success = await event(1, source, '192.0.2.25', 'cowrie.login.success');
    const historical = await event(1, source, '192.0.2.25', 'cowrie.login.failed', '2020-01-01T00:00:00.000Z');
    const used = async (id: string, key = '%') =>
      Number(
        (
          await client.query(
            'SELECT count(*) FROM hia.analysis_events e JOIN hia.detection_rule_settings s ON s.revision_id=e.rule_revision_id WHERE raw_event_id=$1 AND rule_key LIKE $2',
            [id, key],
          )
        ).rows[0].count,
      );
    for (const id of [noIp, historical]) assert.equal(await used(id), 0);
    assert.equal(await used(success, 'repeated_failed_authentication'), 0);
    // A far-future source timestamp must not silence later failures; the original timestamp is kept.
    const skewed = `${source}-skewed`,
      now = (Date.now() - base) / 1000;
    const future = await event(now + 10 * 365 * 86400, skewed);
    await event(now + 1, skewed);
    await event(now + 2, skewed);
    const skew = await client.query(
      `SELECT n.occurred_at > now() + interval '9 years' AS kept, e.analysis_time = r.received_at AS receipt,
      (SELECT count(*)::int FROM hia.detection_alerts WHERE rule_key='repeated_failed_authentication' AND source_id=$2) AS alerts FROM hia.normalized_events n
      JOIN hia.raw_events r ON r.publication_id=n.raw_event_id JOIN hia.analysis_events e USING (raw_event_id) JOIN hia.detection_rule_settings s ON s.revision_id=e.rule_revision_id AND s.rule_key='repeated_failed_authentication' WHERE n.raw_event_id=$1`,
      [future, skewed],
    );
    assert.deepEqual(skew.rows[0], { kept: true, receipt: true, alerts: 1 });
    await createRuleRevision(client, { enabled: false, threshold: 3, windowSeconds: 60 });
    const disabled = await event(200);
    assert.equal(await used(disabled, 'repeated_failed_authentication'), 0);
    assert.equal(await used(disabled), 2); // It still counts for slow guessing and for a later login.
    await createRuleRevision(client, { enabled: true, threshold: 2, windowSeconds: 60 });
    await event(201);
    assert.equal(await count(), 2);
    await event(202);
    assert.equal(await count(), 3);
    await client.query('SAVEPOINT permission_check');
    await assert.rejects(
      client.query("UPDATE hia.normalized_events SET category='other' WHERE raw_event_id=$1", [crossing]),
    );
    await client.query('ROLLBACK TO SAVEPOINT permission_check');
    console.log('Automatic analysis PostgreSQL verification passed; synthetic transaction rolled back.');
  } finally {
    await client.query('ROLLBACK');
    await client.end();
  }
}
main().catch((error: unknown) => {
  console.error('Automatic analysis PostgreSQL verification failed.', error instanceof Error ? error.stack : '');
  process.exitCode = 1;
});
