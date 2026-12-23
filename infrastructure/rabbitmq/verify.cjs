'use strict';
const amqp = require('amqplib');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const name = process.argv[3];
const queue = `hia.verify.${name}`;
const exchange = `hia.verify.${name}.exchange`;
const connect = (user, password) =>
  amqp.connect({
    protocol: 'amqp',
    hostname: 'rabbitmq',
    port: 5672,
    vhost: 'hia',
    username: user,
    password,
    heartbeat: 10,
  });
(async () => {
  if (!/^[a-f0-9]{20}$/.test(name)) throw Error('Invalid test identifier');
  const appPassword = fs.readFileSync('/run/credentials/hia-app.password', 'utf8');
  const verifyPassword = fs.readFileSync('/run/credentials/hia-verify.password', 'utf8');
  if (process.argv[2] === 'publish') {
    await assert.rejects(connect('hia-app', 'invalid-synthetic-password'));
    const app = await connect('hia-app', appPassword);
    const restricted = await app.createChannel();
    restricted.on('error', () => {});
    await assert.rejects(restricted.assertExchange('outside-allowed-scope', 'direct', { durable: true }));
    await app.close();
    const c = await connect('hia-verify', verifyPassword);
    const ch = await c.createConfirmChannel();
    await ch.assertExchange(exchange, 'direct', { durable: true });
    await ch.assertQueue(queue, { durable: true });
    await ch.bindQueue(queue, exchange, 'test');
    ch.publish(exchange, 'test', Buffer.from(name), { persistent: true, mandatory: true });
    await ch.waitForConfirms();
    await ch.close();
    await c.close();
    console.log('Authorized connection accepted; incorrect password rejected; persistent test message confirmed.');
  } else if (process.argv[2] === 'recover') {
    const c = await connect('hia-verify', verifyPassword);
    const ch = await c.createChannel();
    const msg = await ch.get(queue, { noAck: false });
    assert.ok(msg);
    assert.equal(msg.content.toString(), name);
    assert.equal(msg.properties.deliveryMode, 2);
    ch.ack(msg);
    await ch.deleteQueue(queue);
    await ch.deleteExchange(exchange);
    await ch.close();
    await c.close();
    console.log('Confirmed persistent message recovered after broker restart; test queue and exchange removed.');
  } else throw Error('Unknown phase');
})().catch(() => {
  console.error('Broker verification failed.');
  process.exitCode = 1;
});
