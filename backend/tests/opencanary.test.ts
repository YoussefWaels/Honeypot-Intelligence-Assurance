import { describe, expect, it } from 'vitest';
import type { RawEnvelope } from '../src/modules/database/repository.js';
import { OpenCanaryAdapter } from '../src/modules/normalization/opencanary.js';

const adapter = new OpenCanaryAdapter();
const envelope: RawEnvelope = {
  version: 1,
  eventId: 'c9f6f5d8-795c-4a1f-90ec-a2e32a327fd4',
  sourceId: 'authenticated-lab',
  sourceType: 'opencanary',
  receivedAt: '2026-06-23T14:16:00.000Z',
  rawEvent: '',
};
const normalize = (value: unknown) => adapter.normalize({ ...envelope, rawEvent: JSON.stringify(value) });
const sample = {
  logtype: 3000,
  node_id: 'untrusted-sensor',
  src_host: '192.0.2.1',
  src_port: 37434,
  dst_host: '192.0.2.2',
  dst_port: 8080,
  utc_time: '2026-06-23 14:15:26.253618',
  local_time: '2026-06-23 14:15:26.253617',
  local_time_adjusted: '2026-06-23 16:15:26.253619',
  logdata: { PATH: '/index.html', USERAGENT: 'synthetic' },
};

describe('OpenCanary adapter', () => {
  it('maps a representative HTTP event, timestamps, and authenticated attribution', () => {
    const result = normalize({ ...sample, sourceId: 'forged', sourceType: 'cowrie' });
    if (result.status !== 'normalized') throw new Error('expected normalized event');
    expect(result.event).toMatchObject({
      rawEventId: envelope.eventId,
      instanceId: envelope.sourceId,
      honeypotType: 'opencanary',
      originalEventType: '3000',
      category: 'service interaction',
      occurredAt: '2026-06-23T14:15:26.253Z',
      originalTimestamp: sample.utc_time,
      receivedAt: envelope.receivedAt,
      sourceIp: sample.src_host,
      sourcePort: sample.src_port,
      destinationIp: sample.dst_host,
      destinationPort: 8080,
      protocol: 'http',
      sessionId: null,
      message: null,
      attributes: {
        node_id: 'untrusted-sensor',
        sourceId: 'forged',
        local_time_adjusted: sample.local_time_adjusted,
        logdata: sample.logdata,
      },
    });
  });
  it.each([
    [2000, 'authentication', 'ftp'],
    [2001, 'authentication', 'ftp'],
    [3000, 'service interaction', 'http'],
    [3001, 'authentication', 'http'],
    [3002, 'service interaction', 'http'],
    [3003, 'service interaction', 'http'],
    [1001, 'other', null],
    [99999, 'other', null],
  ])('maps logtype %i', (logtype, category, protocol) => {
    const result = normalize({ ...sample, logtype, logdata: { USERNAME: 'synthetic', PASSWORD: 'synthetic' } });
    if (result.status !== 'normalized') throw new Error('expected normalized event');
    expect(result.event).toMatchObject({
      originalEventType: String(logtype),
      category,
      protocol,
      attributes: { logdata: { USERNAME: 'synthetic', PASSWORD: 'synthetic' } },
    });
  });
  it('handles startup placeholders and message', () => {
    const result = normalize({
      logtype: 1001,
      src_host: '',
      dst_host: '',
      src_port: -1,
      dst_port: -1,
      logdata: { msg: { logdata: 'Service started' } },
    });
    if (result.status !== 'normalized') throw new Error('expected normalized event');
    expect(result.event).toMatchObject({
      sourceIp: null,
      sourcePort: null,
      destinationIp: null,
      destinationPort: null,
      occurredAt: null,
      originalTimestamp: null,
      message: 'Service started',
      protocol: null,
      sessionId: null,
    });
  });
  it('does not guess the timezone of a local timestamp or substitute receipt time', () => {
    const result = normalize({ logtype: 3001, local_time_adjusted: '2026-06-23 16:15:26.253619' });
    if (result.status !== 'normalized') throw new Error('expected normalized event');
    expect(result.event.occurredAt).toBeNull();
    expect(result.event.originalTimestamp).toBe('2026-06-23 16:15:26.253619');
    expect(result.event.receivedAt).toBe(envelope.receivedAt);
  });
  it.each([
    null,
    [],
    'text',
    {},
    { logtype: '3000' },
    { logtype: -1 },
    { ...sample, utc_time: '2026-02-30 14:15:26.253618' },
    { ...sample, utc_time: '2026-06-23T14:15:26Z' },
    { ...sample, src_host: 'invalid' },
    { ...sample, dst_port: -2 },
    { ...sample, src_port: 65536 },
    { ...sample, logdata: [] },
  ])('rejects invalid input with a fixed reason', (value) => {
    expect(normalize(value)).toEqual({ status: 'malformed', reason: 'invalid_opencanary_event' });
  });
  it('handles invalid JSON, invalid envelope and unsupported source safely', () => {
    expect(adapter.normalize({ ...envelope, rawEvent: '{sensitive' })).toEqual({
      status: 'malformed',
      reason: 'invalid_opencanary_event',
    });
    expect(adapter.normalize({ ...envelope, eventId: 'invalid', rawEvent: JSON.stringify(sample) })).toEqual({
      status: 'malformed',
      reason: 'invalid_opencanary_event',
    });
    expect(adapter.normalize({ ...envelope, sourceType: 'cowrie' })).toEqual({
      status: 'unsupported',
      reason: 'unsupported_source',
    });
  });
});
