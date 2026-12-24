import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';
import { connect } from 'amqplib';
import { RabbitPublisher } from './dist/modules/messaging/publisher.js';
import { createApp } from './dist/app.js';

const id = process.env.HIA_TEST_ID;
if (!/^[a-f0-9]{20}$/.test(id)) throw Error('Invalid test identifier');
const topology = { exchange: `hia.verify.${id}.exchange`, queue: `hia.verify.${id}`, routingKey: 'raw' };
const password = readFileSync('/run/test/rabbit-password', 'utf8').trim();
const options = { hostname: 'rabbitmq', port: 5672, vhost: 'hia', username: 'hia-verify', password };
if (process.argv[2] === 'cleanup') {
  const connection = await connect({ protocol: 'amqp', ...options });
  const channel = await connection.createChannel();
  await channel.deleteQueue(topology.queue);
  await channel.deleteExchange(topology.exchange);
  await channel.close();
  await connection.close();
  console.log('Temporary synthetic test queue and exchange removed.');
} else {
  const sources = JSON.parse(readFileSync('/run/test/sources.json', 'utf8'));
  const publisher = new RabbitPublisher({ ...options, topology });
  const app = createApp({ ingestion: { sources, sink: publisher } });
  const tls = {
    cert: readFileSync('/run/test/server.pem'),
    key: readFileSync('/run/test/server-key.pem'),
    minVersion: 'TLSv1.2',
  };
  let injectFailure = true;
  const server = createServer(tls, (req, res) => {
    if (injectFailure && req.method === 'POST' && !req.url.includes('direct-test=1')) {
      injectFailure = false;
      req.resume();
      if (process.env.HIA_TEST_RESET === '1') {
        req.socket.destroy();
      } else {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end('{"error":"synthetic_retry"}');
      }
      console.log('INJECTED_RETRY');
      return;
    }
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      try {
        const body = Buffer.concat(chunks);
        const count = JSON.parse(body.toString('utf8')).length;
        res.on('finish', () => console.log(`BATCH records=${count} bytes=${body.length} status=${res.statusCode}`));
      } catch {
        /* Do not print request contents. */
      }
    });
    app(req, res);
  });
  publisher.start();
  server.listen(8443, '0.0.0.0', () => console.log('TEST_SERVER_READY'));
  process.on('SIGTERM', () =>
    server.close(() => {
      void publisher.close();
    }),
  );
}
