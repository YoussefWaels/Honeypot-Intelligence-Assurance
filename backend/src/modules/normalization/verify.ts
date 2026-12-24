import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import type { Channel, ConsumeMessage } from 'amqplib';
import { RawEventConsumer } from '../messaging/consumer.js';
import { createDatabasePool } from '../database/pool.js';
import { RawEventRepository, PublicationConflictError } from '../database/repository.js';
import { NormalizingEventStore } from './processor.js';

// All synthetic fixtures, including backfill, remain inside one outer rollback.
async function verify(): Promise<void> {
  const pool = createDatabasePool({
    host: 'postgres',
    port: 5432,
    database: 'hia',
    user: 'hia_app',
    passwordFile: '/run/postgres/app-password',
    max: 1,
  });
  const client = await pool.connect();
  let failInsert = false;
  const wrapper = {
    query: client.query.bind(client),
    connect: async () => ({
      query: async (sql: string, params?: unknown[]) => {
        if (sql === 'BEGIN') return client.query('SAVEPOINT process_event');
        if (sql === 'COMMIT') return client.query('RELEASE SAVEPOINT process_event');
        if (sql === 'ROLLBACK') return client.query('ROLLBACK TO SAVEPOINT process_event');
        if (failInsert && sql.includes('INSERT INTO hia.normalized_events')) {
          failInsert = false;
          throw new Error('synthetic outage');
        }
        return client.query(sql, params);
      },
      release: () => {},
    }),
  } as unknown as pg.Pool;
  const processor = new NormalizingEventStore(wrapper);
  const repo = new RawEventRepository(wrapper);
  const sourceId = 'stage64-synthetic-' + randomUUID();
  const base = {
    version: 1,
    eventId: randomUUID(),
    sourceId,
    sourceType: 'cowrie',
    receivedAt: '2026-01-02T03:04:05.000Z',
    rawEvent: '{ "eventid": "cowrie.session.connect", "src_ip": "192.0.2.1" }',
  };
  try {
    await client.query('BEGIN');
    assert.equal(await processor.insert(base), 'inserted');
    assert.equal(await processor.insert(base), 'duplicate');
    assert.equal((await repo.findByPublicationId(base.eventId))?.rawEvent, base.rawEvent);
    const normalized = await client.query('SELECT category FROM hia.normalized_events WHERE raw_event_id = $1', [
      base.eventId,
    ]);
    assert.equal(normalized.rowCount, 1);
    assert.equal(normalized.rows[0].category, 'connection');
    await assert.rejects(processor.insert({ ...base, rawEvent: '{}' }), PublicationConflictError);
    // The collector sends a line again in a new message: recognized by its position, also when it could not be normalized.
    const count = async (): Promise<number> =>
      (await client.query('SELECT count(*)::int AS n FROM hia.raw_events WHERE source_id = $1', [sourceId])).rows[0].n;
    for (const [logOffset, rawEvent] of [
      [0, base.rawEvent],
      [100, '{unreadable'],
    ] as const) {
      const line = { ...base, rawEvent, logOffset },
        before = await count();
      assert.equal(await processor.insert({ ...line, eventId: randomUUID() }), 'inserted');
      assert.equal(await processor.insert({ ...line, eventId: randomUUID() }), 'duplicate');
      assert.equal(await count(), before + 1);
      // An equal event on another line, another event at the same position after a rotation, and another honeypot are all kept.
      for (const other of [
        { logOffset: logOffset + 1 },
        { rawEvent: `${rawEvent} ` },
        { sourceId: `${sourceId}-other` },
      ])
        assert.equal(await processor.insert({ ...line, ...other, eventId: randomUUID() }), 'inserted');
    }
    // Without a position nothing is treated as a repeat.
    assert.equal(await processor.insert({ ...base, eventId: randomUUID() }), 'inserted');
    const malformed = { ...base, eventId: randomUUID(), rawEvent: '{broken' };
    await processor.insert(malformed);
    assert.equal((await repo.findByPublicationId(malformed.eventId))?.rawEvent, malformed.rawEvent);
    const failure = await client.query(
      'SELECT outcome, reason FROM hia.normalization_failures WHERE raw_event_id = $1',
      [malformed.eventId],
    );
    assert.deepEqual(failure.rows[0], { outcome: 'malformed', reason: 'invalid_cowrie_event' });
    const canary = { ...base, eventId: randomUUID(), sourceType: 'opencanary', rawEvent: '{"logtype":3001}' };
    await processor.insert(canary);
    assert.equal(
      (await client.query('SELECT category FROM hia.normalized_events WHERE raw_event_id = $1', [canary.eventId]))
        .rows[0].category,
      'authentication',
    );
    const interrupted = { ...base, eventId: randomUUID() };
    failInsert = true;
    await assert.rejects(processor.insert(interrupted));
    assert.equal(await repo.findByPublicationId(interrupted.eventId), null);
    await processor.insert(interrupted);
    assert.equal(
      (await client.query('SELECT 1 FROM hia.normalized_events WHERE raw_event_id = $1', [interrupted.eventId]))
        .rowCount,
      1,
    );
    const historical = { ...base, eventId: randomUUID() };
    await repo.insert(historical);
    assert.equal(await processor.backfill(1, sourceId), 1);
    assert.equal(await processor.backfill(1, sourceId), 0);
    assert.equal(
      (await client.query('SELECT 1 FROM hia.normalized_events WHERE raw_event_id = $1', [historical.eventId]))
        .rowCount,
      1,
    );
    const unsupported = { ...base, eventId: randomUUID(), sourceType: 'unknown' };
    await processor.insert(unsupported);
    assert.equal(
      (
        await client.query('SELECT outcome FROM hia.normalization_failures WHERE raw_event_id = $1', [
          unsupported.eventId,
        ])
      ).rows[0].outcome,
      'unsupported',
    );
    const nul = { ...base, eventId: randomUUID(), rawEvent: '{"eventid":"cowrie.command.input","input":"\\u0000"}' };
    await processor.insert(nul);
    assert.equal(
      (await client.query('SELECT reason FROM hia.normalization_failures WHERE raw_event_id = $1', [nul.eventId]))
        .rows[0].reason,
      'unpersistable_normalized_event',
    );
    // Exercise the real consumer handler against the transactional store without using the application queue.
    let acknowledgments = 0;
    const channel = {
      ack: () => {
        acknowledgments++;
      },
      cancel: async () => ({}),
    } as unknown as Channel;
    const consumer = new RawEventConsumer(
      { hostname: 'unused', port: 5672, username: 'unused', password: 'unused', vhost: 'unused' },
      processor,
      { info: () => {}, warn: () => {}, error: () => {} },
    );
    const internal = consumer as unknown as {
      channel: Channel;
      stopped: boolean;
      handle: (channel: Channel, message: ConsumeMessage) => Promise<void>;
    };
    internal.channel = channel;
    internal.stopped = false;
    const deliver = async (event: typeof base) => {
      const message = {
        content: Buffer.from(JSON.stringify(event)),
        properties: { messageId: event.eventId },
        fields: { consumerTag: 'synthetic' },
      } as ConsumeMessage;
      await internal.handle(channel, message);
    };
    const badDelivery = { ...base, eventId: randomUUID(), rawEvent: '{broken' };
    const goodDelivery = { ...base, eventId: randomUUID() };
    await deliver(badDelivery);
    await deliver(goodDelivery);
    await deliver(goodDelivery);
    assert.equal(acknowledgments, 3);
    assert.equal(
      (await client.query('SELECT 1 FROM hia.normalization_failures WHERE raw_event_id = $1', [badDelivery.eventId]))
        .rowCount,
      1,
    );
    assert.equal(
      (await client.query('SELECT 1 FROM hia.normalized_events WHERE raw_event_id = $1', [goodDelivery.eventId]))
        .rowCount,
      1,
    );
    for (const sql of [
      'DELETE FROM hia.normalization_failures',
      'UPDATE hia.normalization_failures SET reason = reason',
    ]) {
      await client.query('SAVEPOINT denied');
      await assert.rejects(client.query(sql), (error: { code?: string }) => error.code === '42501');
      await client.query('ROLLBACK TO SAVEPOINT denied');
    }
    await client.query('ROLLBACK');
    console.log(
      'Synthetic normalization, recovery, backfill, idempotency and permissions verified; transaction rolled back.',
    );
  } finally {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
    await pool.end();
  }
}
verify().catch(() => {
  console.error('Normalization verification failed.');
  process.exitCode = 1;
});
