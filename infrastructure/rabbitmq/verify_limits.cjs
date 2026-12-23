'use strict';
const amqp = require('amqplib');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const id = process.argv[2];
const queue = 'hia.verify.' + id;
const exchange = queue + '.exchange';
const send = (channel) =>
  new Promise((resolve, reject) =>
    channel.publish(exchange, 'raw', Buffer.alloc(20), { persistent: true, mandatory: true }, (error) =>
      error ? reject(error) : resolve(),
    ),
  );
(async () => {
  assert.match(id, /^[a-f0-9]{20}$/);
  const password = fs.readFileSync('/run/credentials/hia-verify.password', 'utf8').trim();
  const connection = await amqp.connect({
    protocol: 'amqp',
    hostname: 'rabbitmq',
    vhost: 'hia',
    username: 'hia-verify',
    password,
  });
  const channel = await connection.createConfirmChannel();
  try {
    await channel.assertExchange(exchange, 'direct', { durable: true });
    await channel.assertQueue(queue, {
      durable: true,
      arguments: { 'x-max-length-bytes': 32, 'x-overflow': 'reject-publish' },
    });
    await channel.bindQueue(queue, exchange, 'raw');
    await send(channel);
    await assert.rejects(send(channel));
    const first = await channel.get(queue, { noAck: false });
    assert.ok(first);
    assert.equal(first.content.length, 20);
    channel.ack(first);
    assert.equal(await channel.get(queue, { noAck: false }), false);
    await channel.deleteQueue(queue);
    await channel.deleteExchange(exchange);
    console.log('Bounded queue rejected overflow with a negative confirm and retained its first message.');
  } finally {
    await channel.close().catch(() => {});
    await connection.close().catch(() => {});
  }
})().catch(() => {
  console.error(`Queue-limit verification failed; inspect synthetic resource ${queue}.`);
  process.exitCode = 1;
});
