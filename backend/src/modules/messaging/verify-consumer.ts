import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { connect } from 'amqplib';
import { createDatabasePool } from '../database/pool.js';
import { RawEventRepository } from '../database/repository.js';
import { RawEventConsumer } from './consumer.js';
import type { RejectedMessage } from './quarantine.js';

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(predicate: () => boolean): Promise<void> {
  for (let i = 0; i < 200; i++) {
    if (predicate()) return;
    await delay(100);
  }
  throw new Error('Timed out waiting for isolated verification');
}
async function main(): Promise<void> {
  const password = readFileSync('/run/rabbitmq/verify-password', 'utf8').trim();
  const options = { hostname: 'rabbitmq', port: 5672, username: 'hia-verify', password, vhost: 'hia' };
  const connection = await connect({ protocol: 'amqp', ...options });
  connection.on('error', () => {});
  const channel = await connection.createConfirmChannel();
  channel.on('error', () => {});
  const suffix = randomUUID();
  const queue = `hia.verify.consumer.${suffix}`;
  const exchange = `hia.verify.exchange.${suffix}`;
  await channel.assertExchange(exchange, 'direct', { durable: false, autoDelete: true });
  await channel.assertQueue(queue, { durable: true, autoDelete: false });
  await channel.bindQueue(queue, exchange, 'raw');
  const pool = createDatabasePool({
    host: 'postgres',
    port: 5432,
    database: 'hia',
    user: 'hia_app',
    passwordFile: '/run/postgres/app-password',
    max: 1,
  });
  const repository = new RawEventRepository(pool);
  const offlinePool = createDatabasePool({
    host: 'postgres',
    port: 1,
    database: 'hia',
    user: 'hia_app',
    passwordFile: '/run/postgres/app-password',
    max: 1,
  });
  const offlineRepository = new RawEventRepository(offlinePool);
  const event = {
    version: 1,
    eventId: randomUUID(),
    sourceId: 'stage53-synthetic',
    sourceType: 'cowrie',
    receivedAt: '2026-01-02T03:04:05.000Z',
    rawEvent: '{  "synthetic": "\u03a9", "order": [2,1] }',
  };
  let failures = 0;
  let success = 0;
  const rejected: RejectedMessage[] = [];
  const log = {
    info: () => {},
    warn: (message: string) => {
      if (message.startsWith('Event processing unavailable')) failures++;
    },
    error: () => {},
  };
  const store = {
    insert: async (envelope: typeof event) => {
      if (failures === 0) return offlineRepository.insert(envelope);
      const result = await repository.insert(envelope);
      success++;
      return result;
    },
    // Captured in memory so this check never adds rows to the durable quarantine.
    quarantine: async (message: RejectedMessage) => {
      rejected.push(message);
    },
  };
  const consumer = new RawEventConsumer({ ...options, topology: { queue, exchange, routingKey: 'raw' } }, store, log);
  const publish = async (body: unknown, id: string) => {
    channel.publish(exchange, 'raw', Buffer.from(JSON.stringify(body)), { persistent: true, messageId: id });
    await channel.waitForConfirms();
  };
  try {
    consumer.start();
    await publish(event, event.eventId);
    await waitFor(() => failures > 0);
    assert.equal(await repository.findByPublicationId(event.eventId), null);
    await waitFor(() => success === 1);
    assert.equal((await repository.findByPublicationId(event.eventId))?.rawEvent, event.rawEvent);
    await publish(event, event.eventId);
    await waitFor(() => success === 2);
    const count = await pool.query('SELECT count(*)::int AS count FROM hia.raw_events WHERE publication_id = $1', [
      event.eventId,
    ]);
    assert.equal(count.rows[0].count, 1);
    const distinct = { ...event, eventId: randomUUID() };
    await publish(distinct, distinct.eventId);
    await waitFor(() => success === 3);
    assert.equal((await repository.findByPublicationId(distinct.eventId))?.rawEvent, event.rawEvent);
    await publish({ ...event, rawEvent: '{"changed":true}' }, event.eventId);
    await waitFor(() => rejected.length === 1);
    assert.equal(rejected[0]!.reason, 'publication_conflict');
    await publish({ ...event, version: 2 }, event.eventId);
    await waitFor(() => rejected.length === 2);
    assert.equal(rejected[1]!.reason, 'invalid_envelope');
    await publish(distinct, distinct.eventId); // A valid delivery continues after both rejections.
    await waitFor(() => success === 4);
    assert.equal((await repository.findByPublicationId(event.eventId))?.rawEvent, event.rawEvent);
    console.log(
      'Isolated RabbitMQ to PostgreSQL verified: recovery, persistence, exact raw event, redelivery, conflict and invalid rejection without blocking.',
    );
  } finally {
    await consumer.close();
    await offlinePool.end();
    await pool.end();
    await channel.deleteQueue(queue);
    await channel.close();
    await connection.close();
  }
}
main().catch(() => {
  console.error('Isolated consumer verification failed');
  process.exitCode = 1;
});
