'use strict';
const amqp = require('amqplib');
const fs = require('node:fs');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
(async () => {
  const request = JSON.parse(fs.readFileSync(0, 'utf8'));
  const password = fs.readFileSync('/run/inspector/password', 'utf8').trim();
  const connection = await amqp.connect({
    protocol: 'amqp',
    hostname: 'rabbitmq',
    port: 5672,
    vhost: 'hia',
    username: 'hia-inspect',
    password,
    heartbeat: 10,
  });
  let channel;
  try {
    channel = await connection.createChannel();
    const found = new Set();
    let inspected = 0;
    for (; inspected < 64; inspected++) {
      const message = await channel.get('hia.raw.events', { noAck: false });
      if (!message) break;
      assert.equal(message.properties.deliveryMode, 2);
      const envelope = JSON.parse(message.content.toString('utf8'));
      assert.equal(envelope.version, 1);
      assert.equal(envelope.eventId, message.properties.messageId);
      assert.ok(!Number.isNaN(Date.parse(envelope.receivedAt)));
      const hash = crypto.createHash('sha256').update(envelope.rawEvent, 'utf8').digest('hex');
      for (let i = 0; i < request.expected.length; i++) {
        const e = request.expected[i];
        if (hash === e.sha256 && envelope.sourceId === e.sourceId && envelope.sourceType === e.sourceType) found.add(i);
      }
      if (request.forbidden?.includes(hash)) throw new Error('Unexpected forbidden event');
    }
    if (inspected === 64) throw new Error('Inspection limit reached');
    assert.equal(found.size, request.expected.length);
    console.log(
      `Inspected ${inspected} persistent envelopes; matched ${found.size} expected fingerprints. All inspected messages will be requeued.`,
    );
  } finally {
    if (channel) await channel.close().catch(() => {});
    await connection.close().catch(() => {});
  }
})().catch(() => {
  console.error('Queue inspection failed; unacknowledged messages are requeued on disconnect.');
  process.exitCode = 1;
});
