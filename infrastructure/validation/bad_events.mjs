// Sends invalid data through the HTTPS boundary and directly to the broker of the validation copy. lab.py runs it in the backend image.
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { request } from 'node:https';
import { createRequire } from 'node:module';
import { RAW_TOPOLOGY } from '/app/dist/modules/messaging/publisher.js';
const { connect } = createRequire('/app/dist/worker.js')('amqplib');

const [run] = process.argv.slice(2),
  token = /HTTP_Passwd\s+(\S+)/.exec(readFileSync('/run/http-output.conf', 'utf8'))[1];
const post = (body, password = token) =>
  new Promise((resolve, reject) => {
    const sent = request(
      {
        host: 'backend-ingestion',
        port: 8443,
        path: '/api/v1/ingestion/events',
        method: 'POST',
        ca: readFileSync('/run/ca.pem'),
        auth: `cowrie-lab:${password}`,
        headers: { 'content-type': 'application/json' },
      },
      (response) => {
        let text = '';
        response.on('data', (chunk) => {
          text += chunk;
        });
        response.on('end', () => {
          resolve({ status: response.statusCode, body: text ? JSON.parse(text) : null });
        });
      },
    );
    sent.on('error', reject);
    sent.end(body);
  });
const event = (n, over = {}) =>
  JSON.stringify({
    eventid: 'cowrie.session.connect',
    timestamp: new Date().toISOString(),
    src_ip: '198.18.9.9',
    session: 'bad',
    run,
    n,
    ...over,
  });
const batch = await post(
  JSON.stringify([
    { raw_event: event(1) },
    { raw_event: '{not json' },
    { other: 1 },
    { raw_event: event(2, { filler: 'x'.repeat(262_144) }) },
    { raw_event: event(3) },
    { raw_event: JSON.stringify({ run, n: 4 }) },
  ]),
);
const results = {
  batch,
  wrongPassword: (await post('[]', 'wrong')).status,
  notJson: (await post('{')).status,
  emptyBatch: (await post('[]')).status,
};

const connection = await connect({
  protocol: 'amqp',
  hostname: 'rabbitmq',
  port: 5672,
  username: 'hia-app',
  password: readFileSync('/run/hia-app.password', 'utf8').trim(),
  vhost: 'hia',
});
const channel = await connection.createConfirmChannel(),
  publish = (content, messageId) => {
    channel.publish(RAW_TOPOLOGY.exchange, RAW_TOPOLOGY.routingKey, Buffer.from(content), {
      persistent: true,
      messageId,
    });
  };
const id = randomUUID(),
  envelope = (eventId, n) =>
    JSON.stringify({
      version: 1,
      eventId,
      sourceId: 'cowrie-lab',
      sourceType: 'cowrie',
      receivedAt: new Date().toISOString(),
      rawEvent: event(n),
    });
publish('not json', randomUUID());
publish(envelope(randomUUID(), 90), 'another-id');
publish(JSON.stringify({ version: 9 }), randomUUID());
publish(envelope(id, 5), id);
await channel.waitForConfirms();
await connection.close();
console.log(JSON.stringify(results));
