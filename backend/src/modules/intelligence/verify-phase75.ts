import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { connect } from 'amqplib';
import pg from 'pg';
import { RawEventConsumer } from '../messaging/consumer.js';
import { NormalizingEventStore } from '../normalization/processor.js';
import { AnalysisProcessor, AnalysisStore } from './automatic.js';
import { IntelligenceRepository } from './repository.js';
import { CorrelationRepository } from './correlation.js';

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(test: () => Promise<boolean> | boolean): Promise<void> {
  for (let n = 0; n < 300; n++) {
    if (await test()) return;
    await sleep(100);
  }
  throw new Error('Isolated validation timed out');
}
async function main(): Promise<void> {
  const pool = new pg.Pool({
    host: 'postgres',
    database: 'hia',
    user: 'hia_app',
    password: 'phase75-synthetic-app',
    max: 3,
  });
  const options = {
    hostname: 'rabbitmq',
    port: 5672,
    username: 'phase75-test',
    password: 'phase75-synthetic-broker',
    vhost: 'hia',
  };
  const connection = await connect({ protocol: 'amqp', ...options });
  connection.on('error', () => {});
  const channel = await connection.createConfirmChannel();
  channel.on('error', () => {});
  const suffix = randomUUID(),
    queue = `phase75.${suffix}`,
    exchange = `phase75.exchange.${suffix}`;
  await channel.assertExchange(exchange, 'direct', { durable: false, autoDelete: true });
  await channel.assertQueue(queue, { durable: true, autoDelete: false });
  await channel.bindQueue(queue, exchange, 'raw');
  const log = { info: () => {}, warn: () => {}, error: () => {} };
  const store = new NormalizingEventStore(pool);
  let consumer = new RawEventConsumer({ ...options, topology: { queue, exchange, routingKey: 'raw' } }, store, log);
  let analysis = new AnalysisProcessor(new AnalysisStore(pool), log);
  const ids: string[] = [];
  const base = Date.parse('2020-01-01T00:00:00.000Z');
  const source = `phase75-cowrie-${suffix}`,
    canary = `phase75-canary-${suffix}`;
  let previous:
    | { version: number; eventId: string; sourceId: string; sourceType: string; receivedAt: string; rawEvent: string }
    | undefined;
  const publish = async (time: number, kind: 'cowrie' | 'opencanary' = 'cowrie') => {
    const timestamp = new Date(base + time * 1000).toISOString();
    const body =
      kind === 'cowrie'
        ? {
            eventid: 'cowrie.login.failed',
            timestamp,
            src_ip: '192.0.2.75',
            protocol: 'ssh',
            username: 'synthetic',
            password: 'synthetic',
          }
        : {
            logtype: 3000,
            utc_time: timestamp.replace('T', ' ').replace('Z', '000'),
            src_host: '192.0.2.75',
            logdata: {},
          };
    const event = {
      version: 1,
      eventId: randomUUID(),
      sourceId: kind === 'cowrie' ? source : canary,
      sourceType: kind,
      receivedAt: new Date().toISOString(),
      rawEvent: JSON.stringify(body),
    };
    channel.publish(exchange, 'raw', Buffer.from(JSON.stringify(event)), {
      persistent: true,
      messageId: event.eventId,
    });
    await channel.waitForConfirms();
    ids.push(event.eventId);
    previous = event;
    return event.eventId;
  };
  const processed = async (eventIds: string[]) =>
    waitFor(async () => {
      const result = await pool.query(
        'SELECT count(*)::int AS n FROM hia.normalized_events WHERE raw_event_id=ANY($1::uuid[]) AND analysis_pending=false',
        [eventIds],
      );
      return result.rows[0].n === eventIds.length;
    });
  const alertCount = async () =>
    (await pool.query('SELECT count(*)::int AS n FROM hia.detection_alerts WHERE source_id=$1', [source])).rows[0]
      .n as number;
  try {
    consumer.start();
    analysis.start();
    await waitFor(() => consumer.getStatus() === 'ready' && analysis.getStatus() === 'ready');
    for (let i = 0; i < 4; i++) await publish(i);
    await processed(ids);
    assert.equal(await alertCount(), 0);
    await publish(4);
    await processed(ids);
    assert.equal(await alertCount(), 1);
    await publish(5);
    await publish(6);
    await publish(2, 'opencanary');
    await processed(ids);
    assert.equal(await alertCount(), 1);
    const first = await pool.query(
      `SELECT a.rule_revision_id::text, a.scope, a.threshold, a.window_seconds, a.source_id,
      host(a.source_ip) AS source_ip, a.observed_from, a.observed_to, a.evidence_ids::text[] AS ids,
      (SELECT array_agg(raw_event_id::text ORDER BY position) FROM hia.detection_alert_evidence WHERE alert_id=a.alert_id) AS links
      FROM hia.detection_alerts a WHERE a.source_id=$1`,
      [source],
    );
    assert.equal(first.rows[0].scope, 'exclude-known-test');
    assert.equal(first.rows[0].threshold, 5);
    assert.equal(first.rows[0].window_seconds, 60);
    assert.equal(first.rows[0].source_id, source);
    assert.equal(first.rows[0].source_ip, '192.0.2.75');
    assert.deepEqual(first.rows[0].ids, ids.slice(0, 5));
    assert.deepEqual(first.rows[0].links, ids.slice(0, 5));
    assert.equal(first.rows[0].observed_from.toISOString(), '2020-01-01T00:00:00.000Z');
    assert.equal(first.rows[0].observed_to.toISOString(), '2020-01-01T00:00:04.000Z');
    assert.equal(first.rows[0].rule_revision_id, '00000000-0000-4000-8000-000000000001');
    const filter = {
      scope: 'all' as const,
      from: '2020-01-01T00:00:00Z',
      to: '2020-01-02T00:00:00Z',
      instanceIds: [source, canary],
    };
    const stats = await new IntelligenceRepository(pool).statistics(filter);
    assert.equal(stats.total, '8');
    assert.equal(stats.uniqueSourceIps, '1');
    assert.ok(stats.breakdown.some((x) => x.kind === 'instances' && x.value === canary && x.count === '1'));
    const correlation = await new CorrelationRepository(pool).correlate({ filters: filter, windowSeconds: 60 });
    assert.equal(correlation.correlations.length, 1);
    assert.equal(correlation.correlations[0]!.eventCount, 8);
    assert.deepEqual(new Set(correlation.correlations[0]!.evidence.map((e) => e.publicationId)), new Set(ids));
    await consumer.close();
    await analysis.close();
    consumer = new RawEventConsumer({ ...options, topology: { queue, exchange, routingKey: 'raw' } }, store, log);
    analysis = new AnalysisProcessor(new AnalysisStore(pool), log);
    consumer.start();
    analysis.start();
    await waitFor(() => consumer.getStatus() === 'ready' && analysis.getStatus() === 'ready');
    assert.ok(previous);
    const replay = previous;
    channel.publish(exchange, 'raw', Buffer.from(JSON.stringify(replay)), {
      persistent: true,
      messageId: replay.eventId,
    });
    await channel.waitForConfirms();
    await sleep(1000);
    assert.equal(await alertCount(), 1);
    for (let i = 70; i < 75; i++) await publish(i);
    await processed(ids);
    assert.equal(await alertCount(), 2);
    assert.equal(
      (
        await pool.query('SELECT count(*)::int AS n FROM hia.raw_events WHERE source_id=ANY($1::text[])', [
          [source, canary],
        ])
      ).rows[0].n,
      13,
    );
    console.log(
      'Isolated synthetic broker-to-normalization-to-analysis: below threshold 0 alerts, threshold 1, continued 1, restart/replay 1, quiet-gap sequence 2; 13 normalized, statistics and cross-honeypot evidence matched.',
    );
  } finally {
    await consumer.close();
    await analysis.close();
    await channel.deleteQueue(queue).catch(() => {});
    await channel.close().catch(() => {});
    await connection.close().catch(() => {});
    await pool.end();
  }
}
main().catch((error: unknown) => {
  console.error('Isolated Phase 7.5 verification failed:', error instanceof Error ? error.message : 'Error');
  process.exitCode = 1;
});
