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
const user = get('HTTP_User');
const token = get('HTTP_Passwd');
const ca = fs.readFileSync('/run/client/ca.pem');
const marker = process.argv[2];
function post(auth, body) {
  return new Promise((resolve, reject) => {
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
        let result = '';
        res.on('data', (chunk) => {
          result += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(result) }));
      },
    );
    req.on('error', reject);
    req.setTimeout(5000, () => req.destroy());
    req.end(body);
  });
}
(async () => {
  assert.match(marker, /^[a-f0-9]{20}$/);
  const raw = JSON.stringify({ stage: 'hia-stage43', marker });
  const wrong = JSON.stringify({ stage: 'hia-stage43-unauthorized', marker });
  assert.equal((await post(user + ':synthetic-invalid', JSON.stringify([{ raw_event: wrong }]))).status, 401);
  assert.equal((await post(user + ':' + token, '[invalid')).status, 400);
  const invalid = await post(user + ':' + token, JSON.stringify([{ raw_event: 'invalid' }]));
  assert.equal(invalid.status, 200);
  assert.equal(invalid.body.accepted, 0);
  assert.equal(invalid.body.rejected.length, 1);
  const accepted = await post(user + ':' + token, JSON.stringify([{ raw_event: raw }]));
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.accepted, 1);
  assert.equal(accepted.body.failed.length, 0);
  console.log('Authorized synthetic event confirmed; unauthorized and malformed requests rejected.');
})().catch(() => {
  console.error('Ingestion verification failed.');
  process.exitCode = 1;
});
