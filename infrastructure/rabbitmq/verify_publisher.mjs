import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { connect } from 'amqplib';
import { RabbitPublisher } from './dist/modules/messaging/publisher.js';

const id = randomBytes(10).toString('hex');
const testTopology = { exchange: `hia.verify.${id}.exchange`, queue: `hia.verify.${id}`, routingKey: 'raw' };
const base = { hostname: 'rabbitmq', port: 5672, vhost: 'hia' };
const password = (user) => readFileSync(`/run/credentials/${user}.password`, 'utf8').trim();
async function ready(publisher) {
  publisher.start();
  for (let i = 0; i < 100 && !publisher.isReady(); i++) await delay(300);
  assert.ok(publisher.isReady(), 'publisher did not become ready');
}
let app;
let verifier;
let connection;
try {
  app = new RabbitPublisher({ ...base, username: 'hia-app', password: password('hia-app') });
  await ready(app);
  await app.close();
  app = undefined;
  verifier = new RabbitPublisher({
    ...base,
    username: 'hia-verify',
    password: password('hia-verify'),
    topology: testTopology,
  });
  await ready(verifier);
  const event = {
    sourceId: 'test-instance',
    sourceType: 'cowrie',
    receivedAt: '2026-01-01T00:00:00.000Z',
    rawEvent: '{"synthetic":true}',
  };
  await verifier.accept(event);
  connection = await connect({ ...base, protocol: 'amqp', username: 'hia-verify', password: password('hia-verify') });
  const ch = await connection.createChannel();
  const message = await ch.get(testTopology.queue, { noAck: false });
  assert.ok(message);
  assert.equal(message.properties.deliveryMode, 2);
  const envelope = JSON.parse(message.content.toString('utf8'));
  assert.equal(envelope.version, 1);
  assert.equal(envelope.eventId, message.properties.messageId);
  for (const [key, value] of Object.entries(event)) assert.equal(envelope[key], value);
  ch.ack(message);
  await ch.deleteQueue(testTopology.queue);
  await ch.deleteExchange(testTopology.exchange);
  await ch.close();
  await connection.close();
  connection = undefined;
  console.log('Real publisher declared application topology and confirmed a persistent, routable synthetic envelope.');
} catch {
  console.error(`Real publisher verification failed; inspect synthetic test resource hia.verify.${id}.`);
  process.exitCode = 1;
} finally {
  await app?.close();
  await verifier?.close();
  await connection?.close().catch(() => {});
}
