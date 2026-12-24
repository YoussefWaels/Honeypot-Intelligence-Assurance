import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { connect } from 'amqplib';
import { createDatabasePool } from '../database/pool.js';
import { RawEventConsumer } from '../messaging/consumer.js';
import { NormalizingEventStore } from './processor.js';

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(predicate: () => boolean): Promise<void> {
  for (let i = 0; i < 200; i++) {
    if (predicate()) return;
    await delay(100);
  }
  throw new Error('Isolated verification timed out');
}
async function main(): Promise<void> {
  const password = readFileSync('/run/rabbitmq/verify-password', 'utf8').trim();
  const options = { hostname: 'rabbitmq', port: 5672, username: 'hia-verify', password, vhost: 'hia' };
  const connection = await connect({ protocol: 'amqp', ...options });
  connection.on('error', () => {});
  const channel = await connection.createConfirmChannel();
  channel.on('error', () => {});
  const suffix = randomUUID(),
    queue = `hia.verify.normalization.${suffix}`,
    exchange = `hia.verify.normalization.exchange.${suffix}`;
  await channel.assertExchange(exchange, 'direct', { durable: false, autoDelete: true });
  await channel.assertQueue(queue, { durable: true, autoDelete: true });
  await channel.bindQueue(queue, exchange, 'raw');
  const pool = createDatabasePool({
    host: 'postgres',
    port: 5432,
    database: 'hia',
    user: 'hia_app',
    passwordFile: '/run/postgres/app-password',
    max: 1,
  });
  const processor = new NormalizingEventStore(pool);
  let entered = 0,
    completed = 0;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const store = {
    insert: async (raw: Parameters<NormalizingEventStore['insert']>[0]) => {
      entered++;
      if (entered === 1) await gate;
      const result = await processor.insert(raw);
      completed++;
      return result;
    },
    quarantine: async () => {
      throw new Error('Unexpected quarantine');
    },
  };
  const consumer = new RawEventConsumer({ ...options, topology: { queue, exchange, routingKey: 'raw' } }, store, {
    info: () => {},
    warn: () => {},
    error: () => {},
  });
  const base = {
    version: 1,
    sourceId: 'stage65-broker-synthetic',
    sourceType: 'cowrie',
    receivedAt: new Date().toISOString(),
  };
  const bad = { ...base, eventId: randomUUID(), rawEvent: '{broken' };
  const good = {
    ...base,
    eventId: randomUUID(),
    rawEvent: '{"eventid":"cowrie.session.connect","src_ip":"192.0.2.1"}',
  };
  try {
    consumer.start();
    await waitFor(() => consumer.getStatus() === 'ready');
    for (const event of [bad, good])
      channel.publish(exchange, 'raw', Buffer.from(JSON.stringify(event)), {
        persistent: true,
        messageId: event.eventId,
      });
    await channel.waitForConfirms();
    await waitFor(() => entered === 1);
    assert.equal(
      (await pool.query('SELECT count(*)::int AS n FROM hia.raw_events WHERE publication_id = $1', [bad.eventId]))
        .rows[0].n,
      0,
    );
    assert.equal((await channel.checkQueue(queue)).messageCount, 1);
    release();
    // With prefetch 1, delivery of the second message proves broker acknowledgment of the first.
    await waitFor(() => completed === 2);
    const result = await pool.query(
      `SELECT (SELECT count(*) FROM hia.normalization_failures WHERE raw_event_id = $1
      AND outcome = 'malformed' AND reason = 'invalid_cowrie_event')::int AS failed,
      (SELECT count(*) FROM hia.normalized_events WHERE raw_event_id = $2 AND category = 'connection')::int AS normalized,
      (SELECT count(*) FROM hia.raw_events WHERE publication_id IN ($1,$2) AND source_id = $3)::int AS raw`,
      [bad.eventId, good.eventId, base.sourceId],
    );
    assert.deepEqual(result.rows[0], { failed: 1, normalized: 1, raw: 2 });
    assert.equal((await channel.checkQueue(queue)).messageCount, 0);
    console.log(
      'Isolated real-broker check: malformed outcome committed before next delivery; subsequent valid event normalized; two labeled synthetic raw records retained.',
    );
  } finally {
    release();
    await consumer.close();
    await pool.end();
    await channel.close().catch(() => {});
    await connection.close().catch(() => {});
  }
}
main().catch((error: unknown) => {
  console.error('Isolated normalization broker verification failed.', error instanceof Error ? error.name : 'Error');
  if (error instanceof Error && error.stack) console.error(error.stack.split('\n').slice(1, 4).join('\n'));
  process.exitCode = 1;
});
