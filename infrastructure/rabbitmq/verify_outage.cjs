'use strict';
const https = require('node:https');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const config = fs.readFileSync('/run/client/http-output.conf', 'utf8');
const get = (key) => {
  const m = config.match(new RegExp('^\\s*' + key + '\\s+(\\S+)', 'm'));
  if (!m) throw Error('Missing config');
  return m[1];
};
const auth = get('HTTP_User') + ':' + get('HTTP_Passwd');
const ca = fs.readFileSync('/run/client/ca.pem');
(async () => {
  const result = await new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: 'backend-ingestion',
        port: 8443,
        path: '/api/v1/ingestion/events',
        method: 'POST',
        ca,
        servername: 'backend-ingestion',
        rejectUnauthorized: true,
        headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(auth).toString('base64') },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(body) }));
      },
    );
    req.on('error', reject);
    req.setTimeout(12000, () => req.destroy());
    req.end(JSON.stringify([{ raw_event: JSON.stringify({ stage: 'hia-stage44-outage', marker: process.argv[2] }) }]));
  });
  assert.equal(result.status, 503);
  assert.equal(result.body.accepted, 0);
  assert.equal(result.body.failed.length, 1);
  console.log('Broker unavailable: ingestion returned 503 for an unconfirmed event.');
})().catch(() => {
  console.error('Outage response verification failed.');
  process.exitCode = 1;
});
