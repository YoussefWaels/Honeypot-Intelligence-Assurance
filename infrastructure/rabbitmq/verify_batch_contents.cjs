'use strict';
const amqp = require('amqplib');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const id = process.argv[2];
(async () => {
  assert.match(id, /^[a-f0-9]{20}$/);
  const expected = new Set(fs.readFileSync('/run/test/events.json', 'utf8').split('\n').filter(Boolean));
  for (let i = 0; i < 900; i++) expected.add(JSON.stringify({ stage: 'batch-test', i }));
  const total = expected.size;
  assert.ok(total > 900);
  const password = fs.readFileSync('/run/test/rabbit-password', 'utf8').trim();
  const connection = await amqp.connect({
    protocol: 'amqp',
    hostname: 'rabbitmq',
    vhost: 'hia',
    username: 'hia-verify',
    password,
  });
  const channel = await connection.createChannel();
  try {
    await channel.prefetch(32);
    let resolveDone, rejectDone;
    const done = new Promise((resolve, reject) => {
      resolveDone = resolve;
      rejectDone = reject;
    });
    let count = 0;
    const { consumerTag } = await channel.consume(
      'hia.verify.' + id,
      (message) => {
        try {
          assert.ok(message);
          assert.equal(message.properties.deliveryMode, 2);
          const envelope = JSON.parse(message.content.toString('utf8'));
          assert.equal(envelope.sourceId, 'batch-test');
          assert.equal(envelope.sourceType, 'cowrie');
          assert.equal(envelope.eventId, message.properties.messageId);
          assert.ok(expected.delete(envelope.rawEvent));
          channel.ack(message);
          if (++count === total) resolveDone();
        } catch (error) {
          rejectDone(error);
        }
      },
      { noAck: false },
    );
    await done;
    await channel.cancel(consumerTag);
    assert.equal(expected.size, 0);
    assert.equal((await channel.checkQueue('hia.verify.' + id)).messageCount, 0);
    console.log(`All ${total} temporary envelopes preserved their exact synthetic raw events and attribution.`);
  } finally {
    await channel.close().catch(() => {});
    await connection.close().catch(() => {});
  }
})().catch(() => {
  console.error('Temporary batch content verification failed.');
  process.exitCode = 1;
});
