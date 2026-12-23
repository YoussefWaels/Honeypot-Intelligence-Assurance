'use strict';
const https = require('node:https');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { user, token } = JSON.parse(fs.readFileSync('/run/test/client.json', 'utf8'));
const ca = fs.readFileSync('/run/test/ca.pem');
const batch = Array.from({ length: 900 }, (_, i) => ({ raw_event: JSON.stringify({ stage: 'batch-test', i }) }));
const started = Date.now();
const body = JSON.stringify(batch);
const req = https.request(
  {
    hostname: 'backend-ingestion',
    port: 8443,
    servername: 'backend-ingestion',
    ca,
    path: '/api/v1/ingestion/events?direct-test=1',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Basic ' + Buffer.from(user + ':' + token).toString('base64'),
    },
  },
  (res) => {
    let text = '';
    res.on('data', (chunk) => {
      text += chunk;
    });
    res.on('end', () => {
      try {
        const answer = JSON.parse(text);
        assert.equal(res.statusCode, 200);
        assert.equal(answer.accepted, 900);
        assert.deepEqual(answer.failed, []);
        console.log(`900 confirmed records in ${Date.now() - started} ms.`);
      } catch {
        console.error('Large HTTPS batch verification failed.');
        process.exitCode = 1;
      }
    });
  },
);
req.on('error', () => {
  console.error('Large HTTPS batch verification failed.');
  process.exitCode = 1;
});
req.setTimeout(75000, () => req.destroy());
req.end(body);
