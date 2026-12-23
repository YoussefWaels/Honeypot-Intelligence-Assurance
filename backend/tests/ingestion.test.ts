import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { request as httpRequest, type Server } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { gzipSync } from 'node:zlib';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp } from '../src/app.js';
import { INGESTION_LIMITS } from '../src/modules/ingestion/validation.js';
import {
  LaboratoryIngestionSink,
  LABORATORY_SINK_LIMITS,
  type IngestedEvent,
  type IngestionSink,
} from '../src/modules/ingestion/sink.js';

const endpoint = '/api/v1/ingestion/events';
const alphaToken = 'synthetic-alpha-token-for-tests-only';
const betaToken = 'synthetic-beta-token-for-tests-only';
const sources = [
  { id: 'cowrie-alpha', type: 'cowrie', tokenSha256: createHash('sha256').update(alphaToken).digest('hex') },
  { id: 'lab-beta', type: 'synthetic-lab', tokenSha256: createHash('sha256').update(betaToken).digest('hex') },
];
const event = '{"eventid":"cowrie.session.connect","timestamp":"2001-01-01T00:00:00Z"}';

describe('ingestion API', () => {
  const servers: Server[] = [];
  let sink: LaboratoryIngestionSink;
  let server: Server;

  async function listen(ingestionSink: IngestionSink | undefined, deadlineMs?: number): Promise<Server> {
    const instance = createApp({ ingestion: { sources, sink: ingestionSink, deadlineMs } }).listen(0, '127.0.0.1');
    servers.push(instance);
    await once(instance, 'listening');
    return instance;
  }

  beforeEach(async () => {
    sink = new LaboratoryIngestionSink();
    server = await listen(sink);
  });

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((instance) => instance[Symbol.asyncDispose]()));
    vi.restoreAllMocks();
  });

  function authenticatedPost(target = server) {
    return request(target).post(endpoint).auth('cowrie-alpha', alphaToken);
  }

  function postBytes(body: Buffer, contentType: string, contentEncoding?: string) {
    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('Expected a localhost test listener');
    }
    const headers: Record<string, string> = {
      Authorization: `Basic ${Buffer.from(`cowrie-alpha:${alphaToken}`).toString('base64')}`,
      'Content-Type': contentType,
    };
    if (contentEncoding) {
      headers['Content-Encoding'] = contentEncoding;
    }
    return fetch(`http://127.0.0.1:${address.port}${endpoint}`, {
      method: 'POST',
      headers,
      body: Uint8Array.from(body),
    });
  }

  it('accepts a Fluent Bit JSON array with authenticated source and server receipt time', async () => {
    const before = Date.now();
    const response = await authenticatedPost().send([{ raw_event: event }, { raw_event: '{"ok":true}' }]);
    const after = Date.now();

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ accepted: 2, rejected: [], failed: [] });
    expect(response.headers['cache-control']).toBe('no-store');
    const received = sink.snapshot();
    expect(received).toHaveLength(2);
    expect(received[0]).toMatchObject({ sourceId: 'cowrie-alpha', sourceType: 'cowrie', rawEvent: event });
    expect(received[1]).toMatchObject({ sourceId: 'cowrie-alpha', sourceType: 'cowrie', rawEvent: '{"ok":true}' });
    const receivedAt = Date.parse(received[0]!.receivedAt);
    expect(receivedAt).toBeGreaterThanOrEqual(before);
    expect(receivedAt).toBeLessThanOrEqual(after);
    expect(received[1]?.receivedAt).toBe(received[0]?.receivedAt);
  });

  it('keeps the position in the log, and accepts events with a missing or unusable one', async () => {
    const offsets = [0, 4096, undefined, -1, 1.5, 'x', null, 2 ** 60];
    const response = await authenticatedPost().send(offsets.map((log_offset) => ({ raw_event: event, log_offset })));
    expect(response.body).toEqual({ accepted: offsets.length, rejected: [], failed: [] });
    expect(sink.snapshot().map(({ logOffset }) => logOffset)).toEqual([0, 4096, ...Array(6).fill(undefined)]);
  });

  it('preserves original whitespace, field order, escaped characters and timestamps exactly', async () => {
    const rawEvent = ' \t{ "z": 7, "timestamp": "2001-02-03T04:05:06.789Z", "a": "caf\\u00e9", "a": "café" } \r\n';
    const response = await authenticatedPost().send([{ raw_event: rawEvent }]);

    expect(response.body).toEqual({ accepted: 1, rejected: [], failed: [] });
    expect(sink.snapshot()[0]?.rawEvent).toBe(rawEvent);
    expect(Buffer.from(sink.snapshot()[0]!.rawEvent)).toEqual(Buffer.from(rawEvent));
  });

  it('attributes two different instances independently and ignores spoofed outer and inner identity fields', async () => {
    const spoofed = '{"sourceId":"cowrie-alpha","sourceType":"spoofed","receivedAt":"1999-01-01T00:00:00Z"}';
    const alpha = await authenticatedPost().send([{ raw_event: event }]);
    const beta = await request(server)
      .post(endpoint)
      .auth('lab-beta', betaToken)
      .send([
        {
          raw_event: spoofed,
          sourceId: 'cowrie-alpha',
          sourceType: 'spoofed',
          receivedAt: '1999-01-01T00:00:00Z',
          date: 1234,
        },
      ]);

    expect(alpha.status).toBe(200);
    expect(beta.status).toBe(200);
    expect(sink.snapshot()[0]).toMatchObject({ sourceId: 'cowrie-alpha', sourceType: 'cowrie' });
    expect(sink.snapshot()[1]).toEqual({
      sourceId: 'lab-beta',
      sourceType: 'synthetic-lab',
      receivedAt: expect.any(String),
      rawEvent: spoofed,
    });
    expect(sink.snapshot()[1]?.receivedAt).not.toBe('1999-01-01T00:00:00Z');
  });

  it.each([
    undefined,
    'Bearer synthetic-token',
    'Basic invalid-base64!',
    `Basic ${Buffer.from('cowrie-alpha').toString('base64')}`,
    `Basic ${Buffer.from('cowrie-alpha:').toString('base64')}`,
    `Basic ${Buffer.from(`unknown:${alphaToken}`).toString('base64')}`,
    `Basic ${Buffer.from(`cowrie-alpha:${betaToken}`).toString('base64')}`,
    `Basic ${Buffer.from('cowrie-alpha:wrong').toString('base64')}`,
  ])('rejects missing or invalid credentials without accepting events', async (authorization) => {
    const post = request(server).post(endpoint);
    if (authorization) {
      post.set('Authorization', authorization);
    }
    const response = await post.send([{ raw_event: event }]);

    expect(response.status).toBe(401);
    expect(response.headers['www-authenticate']).toContain('Basic');
    expect(response.body).toEqual({ error: 'unauthorized' });
    expect(sink.snapshot()).toEqual([]);
  });

  it('authenticates before parsing an invalid request body', async () => {
    const response = await request(server).post(endpoint).set('Content-Type', 'application/json').send('invalid{');

    expect(response.status).toBe(401);
    expect(response.body).toEqual({ error: 'unauthorized' });
    expect(sink.snapshot()).toEqual([]);
  });

  it('rejects malformed outer JSON without returning or logging its contents', async () => {
    const errorLog = vi.spyOn(console, 'error').mockImplementation(() => {});
    const response = await authenticatedPost()
      .set('Content-Type', 'application/json')
      .send('[{"raw_event":"synthetic-sensitive-payload"');

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: 'invalid_json_body' });
    expect(response.text).not.toContain('synthetic-sensitive-payload');
    expect(errorLog).not.toHaveBeenCalled();
    expect(sink.snapshot()).toEqual([]);
  });

  it.each([{ body: {} }, { body: { raw_event: event } }, { body: [] }])(
    'rejects non-array or empty batches',
    async ({ body }) => {
      const response = await authenticatedPost().send(body);

      expect(response.status).toBe(400);
      expect(response.body).toEqual({ error: 'invalid_batch' });
      expect(sink.snapshot()).toEqual([]);
    },
  );

  it('rejects unsupported media types and compressed JSON bodies', async () => {
    const text = await authenticatedPost().set('Content-Type', 'text/plain').send(event);
    const compressed = await postBytes(gzipSync(JSON.stringify([{ raw_event: event }])), 'application/json', 'gzip');

    expect(text.status).toBe(415);
    expect(text.body).toEqual({ error: 'unsupported_media_type' });
    expect(compressed.status).toBe(415);
    expect(await compressed.json()).toEqual({ error: 'unsupported_media_type' });
    expect(sink.snapshot()).toEqual([]);
  });

  it('rejects unsupported charsets and malformed UTF-8 instead of silently replacing source characters', async () => {
    const utf16 = Buffer.from(JSON.stringify([{ raw_event: event }]), 'utf16le');
    const invalidUtf8 = Buffer.concat([Buffer.from('[{"raw_event":"'), Buffer.from([0xc3, 0x28]), Buffer.from('"}]')]);
    const unsupported = await postBytes(utf16, 'application/json; charset=utf-16le');
    const malformed = await postBytes(invalidUtf8, 'application/json');

    expect(unsupported.status).toBe(415);
    expect(await unsupported.json()).toEqual({ error: 'unsupported_media_type' });
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toEqual({ error: 'invalid_json_body' });
    expect(sink.snapshot()).toEqual([]);
  });

  it('isolates malformed records and accepts the valid records before and after them', async () => {
    const response = await authenticatedPost().send([
      { raw_event: event },
      null,
      {},
      { raw_event: 123 },
      { raw_event: '' },
      { raw_event: '{invalid' },
      { raw_event: '{"later":true}' },
    ]);

    expect(response.status).toBe(200);
    expect(response.body).toEqual({
      accepted: 2,
      rejected: [
        { index: 1, code: 'invalid_record' },
        { index: 2, code: 'invalid_record' },
        { index: 3, code: 'invalid_record' },
        { index: 4, code: 'invalid_json' },
        { index: 5, code: 'invalid_json' },
      ],
      failed: [],
    });
    expect(sink.snapshot().map((record) => record.rawEvent)).toEqual([event, '{"later":true}']);
  });

  it('reports an entirely malformed batch without accepting records', async () => {
    const response = await authenticatedPost().send([{ raw_event: 'invalid' }, { raw_event: false }]);

    expect(response.status).toBe(200);
    expect(response.body).toEqual({
      accepted: 0,
      rejected: [
        { index: 0, code: 'invalid_json' },
        { index: 1, code: 'invalid_record' },
      ],
      failed: [],
    });
    expect(sink.snapshot()).toEqual([]);
  });

  it('accepts syntactically valid raw JSON without imposing a honeypot-specific event schema', async () => {
    const rawEvent = ' \t[1, null, "value"] ';
    const response = await authenticatedPost().send([{ raw_event: rawEvent }]);

    expect(response.body).toEqual({ accepted: 1, rejected: [], failed: [] });
    expect(sink.snapshot()[0]?.rawEvent).toBe(rawEvent);
  });

  it('rejects a request larger than the byte limit before accepting any events', async () => {
    const response = await authenticatedPost().send([{ raw_event: 'x'.repeat(INGESTION_LIMITS.requestBytes) }]);

    expect(response.status).toBe(413);
    expect(response.body).toEqual({ error: 'request_too_large' });
    expect(sink.snapshot()).toEqual([]);
  });

  it('accepts a collector batch larger than the old 1000-record limit', async () => {
    let accepted = 0;
    const target = await listen({
      async accept() {
        accepted += 1;
      },
    });
    const batch = Array.from({ length: 1500 }, () => ({ raw_event: event }));
    const response = await authenticatedPost(target).send(batch);
    expect(response.status).toBe(200);
    expect(response.body.accepted).toBe(1500);
    expect(accepted).toBe(1500);
  });

  it('enforces the per-event UTF-8 byte limit independently of other records', async () => {
    const prefix = '{"x":"';
    const suffix = '"}';
    const repeated = 'é'.repeat((INGESTION_LIMITS.eventBytes - Buffer.byteLength(prefix + suffix)) / 2);
    const atLimit = prefix + repeated + suffix;
    const aboveLimit = prefix + repeated + 'é' + suffix;

    expect(Buffer.byteLength(atLimit)).toBe(INGESTION_LIMITS.eventBytes);
    const response = await authenticatedPost().send([
      { raw_event: atLimit },
      { raw_event: aboveLimit },
      { raw_event: event },
    ]);

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ accepted: 2, rejected: [{ index: 1, code: 'event_too_large' }], failed: [] });
    expect(sink.snapshot().map((record) => record.rawEvent)).toEqual([atLimit, event]);
  });

  it('fails safely with no configured sink and keeps the health endpoint available', async () => {
    const unavailable = await listen(undefined);
    const response = await authenticatedPost(unavailable).send([{ raw_event: event }]);
    const health = await request(unavailable).get('/health');

    expect(response.status).toBe(503);
    expect(response.body).toEqual({ error: 'ingestion_unavailable' });
    expect(health.body).toEqual({ status: 'ok' });
  });

  it('does not return success until every accepted event has completed publication', async () => {
    const releases: Array<() => void> = [];
    const confirmingSink: IngestionSink = {
      accept: () =>
        new Promise<void>((resolve) => {
          releases.push(resolve);
        }),
    };
    const target = await listen(confirmingSink);
    let completed = false;
    const pending = authenticatedPost(target)
      .send([{ raw_event: event }, { raw_event: '{"second":true}' }])
      .then((response) => {
        completed = true;
        return response;
      });
    await vi.waitFor(() => expect(releases).toHaveLength(2));
    expect(completed).toBe(false);
    releases[0]!();
    await delay(10);
    expect(completed).toBe(false);
    releases[1]!();
    expect((await pending).status).toBe(200);
  });

  it('processes 900 slow confirms concurrently with a fixed in-flight bound', async () => {
    let active = 0;
    let peak = 0;
    const seen: IngestedEvent[] = [];
    const target = await listen({
      async accept(record) {
        active += 1;
        peak = Math.max(peak, active);
        await delay(6);
        seen.push(record);
        active -= 1;
      },
    });
    const started = Date.now();
    const response = await authenticatedPost(target).send(
      Array.from({ length: 900 }, (_, index) => ({ raw_event: JSON.stringify({ index }) })),
    );
    expect(response.status).toBe(200);
    expect(response.body).toEqual({ accepted: 900, rejected: [], failed: [] });
    expect(peak).toBe(INGESTION_LIMITS.concurrentPublishes);
    expect(Date.now() - started).toBeLessThan(4000);
    expect(seen).toHaveLength(900);
    expect(seen.every((item) => item.sourceId === 'cowrie-alpha' && item.sourceType === 'cowrie')).toBe(true);
  }, 10000);

  it('returns 503 on the overall deadline and stops starting work', async () => {
    let started = 0;
    const target = await listen(
      {
        async accept() {
          started += 1;
          await delay(200);
        },
      },
      60,
    );
    const response = await authenticatedPost(target).send(Array.from({ length: 900 }, () => ({ raw_event: event })));
    expect(response.status).toBe(503);
    expect(response.body.accepted).toBe(0);
    expect(response.body.failed).toHaveLength(900);
    expect(started).toBe(INGESTION_LIMITS.concurrentPublishes);
    await delay(250);
    expect(started).toBe(INGESTION_LIMITS.concurrentPublishes);
  });

  it('does not return success if the event loop delayed the deadline timer', async () => {
    const target = await listen(
      {
        async accept() {
          const end = performance.now() + 90;
          while (performance.now() < end) {
            /* Simulate an event-loop delay. */
          }
        },
      },
      50,
    );
    const response = await authenticatedPost(target).send([{ raw_event: event }]);
    expect(response.status).toBe(503);
    expect(response.body.accepted).toBe(1);
    expect(response.body.failed).toEqual([]);
  });

  it('reports confirmed records and retryable failures when a batch partially times out', async () => {
    let started = 0;
    const target = await listen(
      {
        async accept(record) {
          started += 1;
          if (JSON.parse(record.rawEvent).index >= 8) await delay(200);
        },
      },
      60,
    );
    const batch = Array.from({ length: 30 }, (_, index) => ({ raw_event: JSON.stringify({ index }) }));
    const response = await authenticatedPost(target).send(batch);
    expect(response.status).toBe(503);
    expect(response.body.accepted).toBe(8);
    expect(response.body.failed.map((record: { index: number }) => record.index)).toEqual(
      Array.from({ length: 22 }, (_, i) => i + 8),
    );
    const countAtDeadline = started;
    await delay(250);
    expect(started).toBe(countAtDeadline);
  });

  it('does not start additional publications after the client disconnects', async () => {
    let started = 0;
    const target = await listen({
      async accept() {
        started += 1;
        await delay(150);
      },
    });
    const address = target.address();
    if (!address || typeof address === 'string') throw new Error('Expected local listener');
    const body = JSON.stringify(Array.from({ length: 900 }, () => ({ raw_event: event })));
    const client = httpRequest({
      host: '127.0.0.1',
      port: address.port,
      path: endpoint,
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Basic ${Buffer.from(`cowrie-alpha:${alphaToken}`).toString('base64')}`,
      },
    });
    client.on('error', () => {});
    client.end(body);
    await vi.waitFor(() => expect(started).toBe(INGESTION_LIMITS.concurrentPublishes));
    client.destroy();
    await delay(250);
    expect(started).toBe(INGESTION_LIMITS.concurrentPublishes);
  });

  it('bounds simultaneous request bodies and returns a retryable busy response', async () => {
    const releases: Array<() => void> = [];
    const target = await listen({
      accept: () =>
        new Promise<void>((resolve) => {
          releases.push(resolve);
        }),
    });
    const start = () =>
      authenticatedPost(target)
        .send([{ raw_event: event }])
        .then((response) => response);
    const first = start();
    const second = start();
    await vi.waitFor(() => expect(releases).toHaveLength(2));
    const third = await authenticatedPost(target).send([{ raw_event: event }]);
    expect(third.status).toBe(503);
    expect(third.body).toEqual({ error: 'ingestion_busy' });
    releases.forEach((release) => release());
    expect((await first).status).toBe(200);
    expect((await second).status).toBe(200);
  });

  it('enforces the request deadline while an authenticated body is still arriving', async () => {
    let publications = 0;
    const target = await listen(
      {
        async accept() {
          publications += 1;
        },
      },
      60,
    );
    const address = target.address();
    if (!address || typeof address === 'string') throw new Error('Expected local listener');
    const result = await new Promise<number>((resolve, reject) => {
      const client = httpRequest(
        {
          host: '127.0.0.1',
          port: address.port,
          path: endpoint,
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': '100',
            authorization: `Basic ${Buffer.from(`cowrie-alpha:${alphaToken}`).toString('base64')}`,
          },
        },
        (response) => {
          response.resume();
          response.on('end', () => {
            resolve(response.statusCode!);
            client.destroy();
          });
        },
      );
      client.on('error', reject);
      client.write('[{"raw_event":');
    });
    expect(result).toBe(503);
    expect(publications).toBe(0);
  });

  it('reports sink failures, continues independent records, and hides error details', async () => {
    const retained: IngestedEvent[] = [];
    const failure = 'synthetic-secret-error-payload';
    const errorLog = vi.spyOn(console, 'error').mockImplementation(() => {});
    const warnLog = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const infoLog = vi.spyOn(console, 'log').mockImplementation(() => {});
    const intermittentSink: IngestionSink = {
      async accept(record) {
        if (record.rawEvent === '{"fail":true}') {
          throw new Error(`${failure} ${alphaToken} ${record.rawEvent}`);
        }
        retained.push(record);
      },
    };
    const target = await listen(intermittentSink);
    const response = await authenticatedPost(target).send([
      { raw_event: event },
      { raw_event: '{"fail":true}' },
      { raw_event: 'invalid' },
      { raw_event: '{"after_failure":true}' },
    ]);

    expect(response.status).toBe(503);
    expect(response.body).toEqual({
      accepted: 2,
      rejected: [{ index: 2, code: 'invalid_json' }],
      failed: [{ index: 1, code: 'sink_unavailable' }],
    });
    expect(retained.map((record) => record.rawEvent)).toEqual([event, '{"after_failure":true}']);
    expect(response.text).not.toContain(failure);
    expect(response.text).not.toContain(alphaToken);
    expect(response.text).not.toContain('after_failure');
    expect(errorLog).not.toHaveBeenCalled();
    expect(warnLog).not.toHaveBeenCalled();
    expect(infoLog).not.toHaveBeenCalled();
  });

  it('reports exhausted laboratory sink capacity without evicting earlier events', async () => {
    const batch = Array.from({ length: LABORATORY_SINK_LIMITS.records + 1 }, (_, index) => ({
      raw_event: JSON.stringify({ index }),
    }));
    const response = await authenticatedPost().send(batch);

    expect(response.status).toBe(503);
    expect(response.body).toEqual({
      accepted: LABORATORY_SINK_LIMITS.records,
      rejected: [],
      failed: [{ index: LABORATORY_SINK_LIMITS.records, code: 'sink_unavailable' }],
    });
    expect(sink.snapshot().map((record) => record.rawEvent)).toEqual(
      batch.slice(0, -1).map((record) => record.raw_event),
    );
  });

  it('enforces the laboratory sink total raw-event byte capacity', async () => {
    const rawEvent = '"' + 'x'.repeat(INGESTION_LIMITS.eventBytes - 2) + '"';
    const record = { sourceId: 'cowrie-alpha', sourceType: 'cowrie', receivedAt: new Date().toISOString(), rawEvent };
    const count = LABORATORY_SINK_LIMITS.rawEventBytes / INGESTION_LIMITS.eventBytes;

    for (let index = 0; index < count; index += 1) {
      await sink.accept(record);
    }
    await expect(sink.accept({ ...record, rawEvent: event })).rejects.toThrow('capacity exhausted');
    expect(sink.snapshot()).toHaveLength(count);
  });
});
