import { createHash } from 'node:crypto';
import { appendFile, mkdir, mkdtemp, rm, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type pg from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCheck } from '../src/modules/assurance/checks.js';
import {
  createCollectionChecks,
  evaluateGaps,
  evaluateTrace,
  type CollectionDependencies,
  type GapInput,
  type StoredEvents,
  type TracedEvent,
} from '../src/modules/assurance/collection-checks.js';
import { collectionSchema, type CollectionEvidence } from '../src/modules/assurance/input.js';
import { instanceFrom, templateByKey } from '../src/modules/honeypots/templates.js';
import { labInstances } from '../src/modules/assurance/lab.js';
import { bufferedHashes, observeLog, readLog } from '../src/modules/assurance/log-reader.js';
import { TestActivityRepository, type TestActivity } from '../src/modules/intelligence/test-activity.js';

const [cowrie, canary] = [labInstances[0]!, labInstances[1]!];
const NOW = Date.parse('2026-12-22T12:00:00.000Z');
const at = (ms = 0): string => new Date(NOW + ms).toISOString();
const sha = (text: string): string => createHash('sha256').update(text).digest('hex');
const MARKER = `hia-test-${'ab'.repeat(16)}`;
const ASSESSMENT = '3d6f0a52-0b7c-4b7e-9d53-2f0f5b1c7a10',
  ACTIVITY = '7a0a4d0e-6b43-4f0f-8a53-9d3a5a0b1c2d';
const cleanups: Array<() => Promise<unknown>> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0)) await cleanup();
});

const source = {
  eventid: 'cowrie.login.failed',
  username: MARKER,
  password: 'synthetic-captured-value',
  timestamp: at(500),
};
const raw = JSON.stringify(source);
type Log = NonNullable<CollectionEvidence['log']>;
const log = (change: Partial<Log> = {}): Log => ({
  status: 'read',
  readAt: at(5000),
  periodFrom: at(-3600_000),
  coveredFrom: at(-3600_000),
  uncoveredReason: null,
  rotatedFilesRead: 0,
  unreadableLines: 0,
  bufferStatus: 'read',
  entries: [],
  marked: { count: 1, sha256: sha(raw), time: at(500), buffered: false },
  ...change,
});
const collected = (change: Partial<CollectionEvidence> = {}): CollectionEvidence => ({
  version: 1,
  instanceId: 'cowrie-lab',
  assessmentId: ASSESSMENT,
  endedAt: at(6000),
  activityId: ACTIVITY,
  interaction: {
    sentAt: at(),
    endedAt: at(1000),
    clientAddress: '192.0.2.9',
    clientPort: 40000,
    serverAddress: '192.0.2.1',
    serverPort: 2222,
    expected: true,
  },
  log: log(),
  deliveries: { accepted: 1, failed: 0, lastAcceptedAt: at(1500) },
  ...change,
});
const stored = (change: Partial<TracedEvent> = {}): TracedEvent => ({
  sourceId: 'cowrie-lab',
  honeypotType: 'cowrie',
  rawEvent: raw,
  receivedAt: new Date(NOW + 1400),
  insertedAt: new Date(NOW + 1600),
  linkedRawEvent: change.rawEvent ?? raw,
  failure: null,
  normalizedAt: new Date(NOW + 1700),
  labelled: true,
  originalEventType: 'cowrie.login.failed',
  category: 'authentication',
  occurredAt: new Date(NOW + 500),
  originalTimestamp: at(500),
  sourceIp: '192.0.2.9',
  sourcePort: 40000,
  destinationIp: '192.0.2.1',
  destinationPort: 2222,
  protocol: 'ssh',
  sessionId: 'abc',
  message: 'login attempt',
  attributes: source,
  ...change,
});

describe('test event tracing', () => {
  it('confirms every step and records elapsed times', () => {
    const result = evaluateTrace(cowrie, collected(), [stored()], 100);
    expect(result).toMatchObject({
      status: 'Passed',
      evidence: {
        lastConfirmedStep: 'linked to its raw event',
        recordedAfterMs: 500,
        receivedAfterMs: 1400,
        storedAfterMs: 1600,
        normalizedAfterMs: 1700,
        storedCopies: 1,
        excludedFromOperationalResults: true,
      },
    });
    expect((result.evidence.steps as string[]).every((s) => s.endsWith(': confirmed'))).toBe(true);
    expect(JSON.stringify(result)).not.toContain(MARKER);
    expect(JSON.stringify(result)).not.toContain('synthetic-captured-value');
  });
  it('checks OpenCanary against its own expectations', () => {
    const event = { logtype: 3000, logdata: { USERAGENT: MARKER } };
    const text = JSON.stringify(event);
    const input = collected({ log: log({ marked: { count: 1, sha256: sha(text), time: at(500), buffered: false } }) });
    input.interaction!.serverPort = 8080;
    const row = stored({
      sourceId: 'opencanary-lab',
      honeypotType: 'opencanary',
      rawEvent: text,
      attributes: event,
      originalEventType: '3000',
      category: 'service interaction',
      protocol: 'http',
      destinationPort: 8080,
      sessionId: null,
      message: null,
    });
    expect(evaluateTrace(canary, input, [row], 0).status).toBe('Passed');
    expect(evaluateTrace(canary, input, [{ ...row, protocol: null }], 0).evidence.findings).toEqual([
      'Failed: missing fields: protocol',
    ]);
  });
  it('expects a login from a honeypot that is only a file server', () => {
    const files = instanceFrom(templateByKey('file-server')!, 'file-server-0001', 'Files'),
      event = { logtype: 2000, logdata: { USERNAME: MARKER, PASSWORD: 'x' } },
      text = JSON.stringify(event);
    const input = collected({ log: log({ marked: { count: 1, sha256: sha(text), time: at(500), buffered: false } }) });
    input.interaction!.serverPort = 2121;
    const row = stored({
      sourceId: files.sourceId,
      honeypotType: 'opencanary',
      rawEvent: text,
      attributes: event,
      originalEventType: '2000',
      category: 'authentication',
      protocol: 'ftp',
      destinationPort: 2121,
      sessionId: null,
      message: null,
    });
    expect(evaluateTrace(files, input, [row], 0).status).toBe('Passed');
    expect(evaluateTrace(files, input, [{ ...row, originalEventType: '3000' }], 0).evidence.findings).toEqual([
      'Failed: incorrect fields: originalEventType',
    ]);
  });
  it.each<[string, Partial<CollectionEvidence>, string, string]>([
    ['not recorded', { log: log({ marked: null }) }, 'test event sent', 'honeypot log does not contain'],
    [
      'not forwarded',
      { deliveries: { accepted: 0, failed: 0, lastAcceptedAt: null } },
      'recorded by the honeypot',
      'no accepted delivery',
    ],
    [
      'only an earlier delivery',
      { deliveries: { accepted: 1, failed: 0, lastAcceptedAt: at(400) } },
      'recorded by the honeypot',
      'no accepted delivery',
    ],
    [
      'held by the collector',
      { log: log({ marked: { count: 1, sha256: sha(raw), time: at(500), buffered: true } }) },
      'recorded by the honeypot',
      "still in the collector's buffer",
    ],
    ['not stored before the timeout', {}, 'forwarded by the collector', 'not stored within 45 seconds'],
  ])('names the last confirmed step when the event is %s', (_name, change, last, finding) => {
    const result = evaluateTrace(cowrie, collected(change), [], 45_000);
    expect(result).toMatchObject({ status: 'Failed', evidence: { lastConfirmedStep: last } });
    expect(result.evidence.findings).toHaveLength(1);
    expect((result.evidence.findings as string[])[0]).toContain(finding);
  });
  it.each<[string, Partial<TracedEvent>, string, string]>([
    ['altered content', { rawEvent: `${raw} ` }, 'forwarded by the collector', 'differs from the honeypot log'],
    ['the wrong source', { sourceId: 'other' }, 'raw event stored exactly', 'different source'],
    ['the wrong type', { honeypotType: 'opencanary' }, 'raw event stored exactly', 'different source'],
    [
      'a normalization failure',
      { linkedRawEvent: null, failure: 'malformed: invalid_cowrie_event', labelled: false },
      'raw event stored exactly',
      'malformed: invalid_cowrie_event',
    ],
    [
      'a missing field',
      { sourceIp: null, sessionId: null },
      'raw event stored exactly',
      'missing fields: sourceIp, sessionId',
    ],
    [
      'incorrect fields',
      { category: 'other', occurredAt: new Date(NOW + 3600_000), attributes: {} },
      'raw event stored exactly',
      'incorrect fields: category, occurredAt, attributes',
    ],
    ['a link to another event', { linkedRawEvent: '{}' }, 'normalized correctly', 'cannot be reached'],
    ['no label match', { labelled: false }, 'linked to its raw event', 'not recognized as test activity'],
  ])('fails for %s', (_name, change, last, finding) => {
    const result = evaluateTrace(cowrie, collected(), [stored(change)], 0);
    expect(result).toMatchObject({ status: 'Failed', evidence: { lastConfirmedStep: last } });
    expect((result.evidence.findings as string[]).join()).toContain(finding);
  });
  it('warns about duplicates, prefers the correct copy and never passes without the honeypot log', () => {
    expect(evaluateTrace(cowrie, collected(), [stored(), stored()], 0)).toMatchObject({
      status: 'Warning',
      evidence: { storedCopies: 2 },
    });
    expect(evaluateTrace(cowrie, collected(), [stored({ sourceId: 'other' }), stored()], 0).status).toBe('Passed');
    expect(evaluateTrace(cowrie, collected({ log: null, deliveries: null }), [stored()], 0)).toMatchObject({
      status: 'Not Assessed',
      evidence: { lastConfirmedStep: 'forwarded by the collector' },
    });
    expect(evaluateTrace(cowrie, collected({ interaction: null }), [], 0)).toMatchObject({
      status: 'Not Assessed',
      evidence: { reason: 'test_event_not_confirmed_sent' },
    });
    const unexpected = collected();
    unexpected.interaction!.expected = false;
    expect(evaluateTrace(cowrie, unexpected, [stored()], 0).status).toBe('Failed');
  });
});

describe('collection gaps', () => {
  const entry = (id: string, ms = -600_000, buffered = false) => ({ sha256: sha(id), time: at(ms), buffered });
  const row = (id: string, count = 1, ms = -600_000): StoredEvents => ({
    sha256: sha(id),
    count,
    firstTime: new Date(NOW + ms),
  });
  const gaps = (change: Partial<Log>, input: Partial<GapInput> = {}) =>
    evaluateGaps(collected({ log: log(change) }), {
      stored: [],
      quarantined: 0,
      queuedMessages: 0,
      processing: 'ready',
      ...input,
    });
  it('passes only a fully compared period and never claims complete collection', () => {
    const result = gaps({ entries: [entry('a'), entry('b'), entry('b')] }, { stored: [row('a'), row('b', 2)] });
    expect(result).toMatchObject({
      status: 'Passed',
      evidence: { loggedEvents: 3, matchedEvents: 3, possiblyMissing: 0, duplicates: 0, inTransit: 0 },
    });
    expect(result.evidence.note).toContain('does not prove complete collection');
  });
  it('separates missing, duplicate, in-transit and unlogged events', () => {
    const result = gaps(
      {
        entries: [
          entry('lost', -500_000),
          entry('lost', -400_000),
          entry('twice'),
          entry('held', -300_000, true),
          entry('new', 4000),
        ],
      },
      { stored: [row('twice', 3), row('lost'), row('unlogged'), row('older', 1, -4000_000)] },
    );
    expect(result).toMatchObject({
      status: 'Warning',
      evidence: {
        possiblyMissing: 1,
        firstUnmatchedAt: at(-400_000),
        duplicates: 2,
        inTransit: 2,
        inCollectorBuffer: 1,
        recentlyLogged: 1,
        storedWithoutLogEntry: 1,
        matchedEvents: 2,
      },
    });
    expect(gaps({ entries: [entry('new', 4000)] })).toMatchObject({
      status: 'Not Assessed',
      evidence: { reason: 'events_in_transit' },
    });
  });
  it('allows for queued messages, paused processing and quarantine', () => {
    const entries = [entry('a'), entry('b'), entry('c')];
    expect(gaps({ entries }, { queuedMessages: 1, processing: 'backoff' })).toMatchObject({
      status: 'Warning',
      evidence: { possiblyQueued: 2, possiblyMissing: 1, processing: 'backoff' },
    });
    expect(gaps({}, { quarantined: 2 })).toMatchObject({ status: 'Warning', evidence: { quarantinedAllHoneypots: 2 } });
    expect(gaps({}, { queuedMessages: null })).toMatchObject({
      status: 'Not Assessed',
      evidence: { reason: 'processing_state_unavailable' },
    });
  });
  it('does not assess unreadable or unavailable periods', () => {
    const rotated = {
      coveredFrom: at(-60_000),
      uncoveredReason: 'rotated_log_unavailable' as const,
      entries: [entry('a', -30_000)],
    };
    expect(gaps(rotated, { stored: [row('a', 1, -30_000), row('before', 1, -600_000)] })).toMatchObject({
      status: 'Not Assessed',
      evidence: {
        reason: 'period_partly_not_assessed',
        notAssessedPeriods: [`${at(-3600_000)} to ${at(-60_000)}: rotated_log_unavailable`],
        storedWithoutLogEntry: 0,
      },
    });
    expect(gaps({ unreadableLines: 1 }).status).toBe('Not Assessed');
    for (const status of ['missing', 'unreadable'] as const)
      expect(gaps({ status })).toMatchObject({
        status: 'Not Assessed',
        evidence: { reason: `honeypot_log_${status}` },
      });
    expect(
      evaluateGaps(collected({ log: null }), { stored: [], quarantined: 0, queuedMessages: 0, processing: 'ready' })
        .status,
    ).toBe('Not Assessed');
  });
});

describe('collection checks', () => {
  const label: TestActivity = {
    activityId: ACTIVITY,
    purpose: 'controlled-interaction',
    instanceId: 'cowrie-lab',
    assessmentId: ASSESSMENT,
    marker: MARKER,
    address: null,
    startsAt: at(-1000),
    endsAt: at(59_000),
  };
  const checks = (change: Partial<CollectionDependencies>, value = collected()) => {
    const trace = vi.fn(async () => [stored()]);
    const list = createCollectionChecks({
      input: {
        snapshot: async () => ({ ok: false, reason: 'missing' }),
        probe: async () => ({ ok: false, reason: 'missing' }),
        collection: async () => ({ ok: true, value }),
      },
      repository: { trace, stored: async () => [], quarantinedSince: async () => 0 },
      activity: async () => label,
      waitMs: 60,
      pollMs: 10,
      ...change,
    });
    return {
      trace,
      run: async (id: string) =>
        (await runCheck(
          list.find((c) => c.id === id)!,
          cowrie,
        ))!,
    };
  };
  it('waits for a late event and gives up after a bounded time', async () => {
    const trace = vi.fn<() => Promise<TracedEvent[]>>().mockResolvedValueOnce([]).mockResolvedValue([stored()]);
    const repository = { trace, stored: async () => [], quarantinedSince: async () => 0 };
    expect((await checks({ repository }).run('pipeline.event-collection')).status).toBe('Passed');
    expect(trace).toHaveBeenCalledWith(MARKER, at(-1000));
    trace.mockReset().mockResolvedValue([]);
    expect(await checks({ repository }).run('pipeline.event-collection')).toMatchObject({
      status: 'Failed',
      evidence: { lastConfirmedStep: 'forwarded by the collector' },
    });
    expect(trace.mock.calls.length).toBeGreaterThan(1);
  });
  it('requires a recorded label of this assessment and usable input', async () => {
    for (const activity of [
      null,
      { ...label, assessmentId: ACTIVITY },
      { ...label, instanceId: 'other' },
      { ...label, marker: null },
    ]) {
      const { run, trace } = checks({ activity: async () => activity });
      expect(await run('pipeline.event-collection')).toMatchObject({
        status: 'Not Assessed',
        evidence: { reason: 'test_activity_not_recorded' },
      });
      expect(trace).not.toHaveBeenCalled();
    }
    const input: CollectionDependencies['input'] = {
      snapshot: async () => ({ ok: false, reason: 'missing' }),
      probe: async () => ({ ok: false, reason: 'missing' }),
      collection: async () => ({ ok: false, reason: 'stale' }),
    };
    for (const id of ['pipeline.event-collection', 'pipeline.collection-gaps'])
      expect((await checks({ input }).run(id)).evidence.reason).toBe('collection_stale');
  });
  it('accepts only the documented collection fields', () => {
    expect(collectionSchema.safeParse(collected()).success).toBe(true);
    expect(collectionSchema.safeParse({ ...collected(), raw: 'x' }).success).toBe(false);
  });
});

describe('honeypot log reader', () => {
  const line = (id: string, ms: number): string => JSON.stringify({ eventid: id, timestamp: at(ms) });
  async function files() {
    const root = await mkdtemp(join(tmpdir(), 'hia-log-'));
    cleanups.push(() => rm(root, { recursive: true, force: true }));
    const buffer = join(root, 'buffer');
    await mkdir(join(buffer, 'tail.0'), { recursive: true });
    return { root, buffer, path: join(root, 'cowrie.json') };
  }
  const request = { honeypotType: 'cowrie' as const, from: at(-1000), marker: null };
  it('returns hashes and times for complete lines within the period only', async () => {
    const { root, buffer, path } = await files();
    await writeFile(path, `${line('old', -5000)}\n${line('new', 0)}\nnot json\n${line('partial', 1)}`);
    const result = await readLog(root, buffer, request);
    expect(result).toMatchObject({
      status: 'read',
      coveredFrom: at(-1000),
      unreadableLines: 1,
      entries: [{ sha256: sha(line('new', 0)), time: at(), buffered: false }],
    });
    expect(JSON.stringify(result)).not.toContain('eventid');
  });
  it('includes readable rotated logs that cover the period, oldest first', async () => {
    const { root, buffer, path } = await files();
    const write = async (name: string, ms: number[], modified: number): Promise<void> => {
      await writeFile(join(root, name), ms.map((m) => `${line(name, m)}\n`).join(''));
      await utimes(join(root, name), new Date(NOW + modified), new Date(NOW + modified));
    };
    await write('cowrie.json', [100], 100);
    await write('cowrie.json.2026-12-21', [-900, -100], -100);
    await write('cowrie.json.2026-12-20', [-2000, -950], -950);
    await write('cowrie.json.2026-12-19', [-90_000], -90_000);
    const result = await readLog(root, buffer, request);
    expect(result).toMatchObject({ coveredFrom: at(-1000), uncoveredReason: null, rotatedFilesRead: 2 });
    expect(result.entries.map((e) => e.time)).toEqual([at(-950), at(-900), at(-100), at(100)]);
    // The total size limit applies across files, and the marker is found in any of them.
    expect(
      await readLog(root, buffer, { ...request, marker: 'cowrie.json.2026-12-21' }, { bytes: 250, entries: 10 }),
    ).toMatchObject({ coveredFrom: at(-900), uncoveredReason: 'size_limit', marked: { count: 2 } });
    expect(await readLog(root, buffer, request, { bytes: 10_000, entries: 2 })).toMatchObject({
      coveredFrom: at(-100),
      uncoveredReason: 'size_limit',
    });
    await rm(path);
    expect((await readLog(root, buffer, request)).status).toBe('missing');
  });
  it('does not assess the part before a rotated log that is unreadable, missing or deleted', async () => {
    const { root, buffer, path } = await files();
    await writeFile(path, `${line('a', -500)}\n`);
    await mkdir(`${path}.2026-12-21`); // Cannot be read as a file.
    expect(await readLog(root, buffer, request)).toMatchObject({
      coveredFrom: at(-500),
      uncoveredReason: 'rotated_log_unavailable',
      rotatedFilesRead: 0,
    });

    const canaryLine = (ms: number): string =>
      `${JSON.stringify({ logtype: 3000, utc_time: at(ms).replace('T', ' ').replace('Z', '000') })}\n`;
    const read = () => readLog(root, buffer, { ...request, honeypotType: 'opencanary' });
    const rotate = (n: number | null, ms: number) =>
      writeFile(join(root, `opencanary.json${n ? `.${n}` : ''}`), canaryLine(ms));
    await rotate(null, -100);
    await rotate(1, -200);
    await rotate(2, -300);
    expect(await read()).toMatchObject({ uncoveredReason: null, rotatedFilesRead: 2 });
    await rotate(3, -400); // The oldest file kept: an older one may have been deleted.
    expect(await read()).toMatchObject({
      coveredFrom: at(-400),
      uncoveredReason: 'rotated_log_unavailable',
      rotatedFilesRead: 3,
    });
    await rm(join(root, 'opencanary.json.2'));
    expect(await read()).toMatchObject({
      coveredFrom: at(-200),
      uncoveredReason: 'rotated_log_unavailable',
      rotatedFilesRead: 1,
    });
  });
  it('reports a missing log and an unreadable collector buffer', async () => {
    const { root, buffer, path } = await files();
    expect((await readLog(root, buffer, request)).status).toBe('missing');
    await writeFile(path, `${line('a', 0)}\n`);
    expect((await readLog(root, join(root, 'absent'), request)).bufferStatus).toBe('unreadable');
  });
  it('finds undelivered events in collector chunks and ignores damaged ones', async () => {
    const { root, buffer, path } = await files();
    const pack = (text: string): Buffer => {
      const body = Buffer.from(text),
        head = Buffer.alloc(3);
      head[0] = 0xda;
      head.writeUInt16BE(body.length, 1);
      return Buffer.concat([Buffer.from([0x81, 0xa9]), Buffer.from('raw_event'), head, body]);
    };
    const chunk = Buffer.concat([
      Buffer.alloc(20),
      pack(line('held', 0)),
      pack('x'),
      Buffer.from([0xa9]),
      Buffer.from('raw_event'),
      Buffer.from([0xdb, 0xff, 0xff, 0xff, 0xff]),
    ]);
    expect([...bufferedHashes(chunk)]).toEqual([sha(line('held', 0)), sha('x')]);
    await writeFile(join(buffer, 'tail.0', '1.flb'), chunk);
    await writeFile(path, `${line('held', 0)}\n${line('sent', 0)}\n`);
    expect((await readLog(root, buffer, request)).entries.map((e) => e.buffered)).toEqual([true, false]);
  });
  it('waits for the marked event, but not indefinitely', async () => {
    const { root, buffer, path } = await files();
    const waits = { recordMs: 400, forwardMs: 30, settleMs: 5, pollMs: 10 };
    await writeFile(path, '');
    setTimeout(() => {
      void appendFile(path, `${raw}\n`);
    }, 50);
    expect((await observeLog(root, buffer, { ...request, marker: MARKER }, waits)).marked).toMatchObject({
      count: 1,
      sha256: sha(raw),
      time: at(500),
    });
    expect(
      (await observeLog(root, buffer, { ...request, marker: `${MARKER}-other` }, { ...waits, recordMs: 30 })).marked,
    ).toBeNull();
  });
});

describe('test activity labels', () => {
  const input = {
    purpose: 'controlled-interaction' as const,
    instanceId: 'cowrie-lab',
    assessmentId: ASSESSMENT,
    match: 'marker' as const,
    seconds: 60,
  };
  it('records a fresh random marker and refuses unlimited or unattributed labels', async () => {
    const query = vi.fn(async (_sql: string, _values: unknown[]) => ({ rowCount: 1, rows: [{}] }));
    const repository = new TestActivityRepository({ query } as unknown as Pick<pg.Pool, 'query'>);
    await repository.record(input);
    await repository.record(input);
    const markers = query.mock.calls.map(([, values]) => values[4]);
    expect(markers[0]).toMatch(/^hia-test-[0-9a-f]{32}$/);
    expect(markers[0]).not.toBe(markers[1]);
    for (const change of [
      { seconds: 601 },
      { seconds: 0 },
      { assessmentId: null },
      { match: { address: '192.0.2.0/24' } },
    ]) {
      await expect(repository.record({ ...input, ...change } as typeof input)).rejects.toThrow();
    }
    expect(query).toHaveBeenCalledTimes(2);
    query.mockResolvedValue({ rowCount: 0, rows: [] });
    await expect(repository.record(input)).rejects.toThrow('not running');
  });
});
