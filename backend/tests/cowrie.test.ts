import { describe, expect, it } from 'vitest';
import { CowrieAdapter } from '../src/modules/normalization/cowrie.js';
import type { RawEnvelope } from '../src/modules/database/repository.js';

const adapter = new CowrieAdapter();
const envelope: RawEnvelope = {
  version: 1,
  eventId: 'c9f6f5d8-795c-4a1f-90ec-a2e32a327fd4',
  sourceId: 'authenticated-lab',
  sourceType: 'cowrie',
  receivedAt: '2026-06-23T14:16:00.000Z',
  rawEvent: '',
};
const normalize = (value: unknown) => adapter.normalize({ ...envelope, rawEvent: JSON.stringify(value) });
const sample = {
  eventid: 'cowrie.session.connect',
  src_ip: '192.0.2.1',
  src_port: 37434,
  dst_ip: '192.0.2.2',
  dst_port: 2222,
  session: '0000000000000001',
  protocol: 'ssh',
  message: 'New connection',
  sensor: 'untrusted-sensor',
  timestamp: '2026-06-23T14:15:26.253618Z',
};

describe('Cowrie adapter', () => {
  it('maps a representative connection and retains original microseconds and untrusted attributes', () => {
    const result = normalize({ ...sample, sourceId: 'forged', sourceType: 'opencanary' });
    expect(result.status).toBe('normalized');
    if (result.status !== 'normalized') throw new Error('expected event');
    expect(result.event).toMatchObject({
      rawEventId: envelope.eventId,
      instanceId: envelope.sourceId,
      honeypotType: 'cowrie',
      originalEventType: sample.eventid,
      category: 'connection',
      occurredAt: '2026-06-23T14:15:26.253Z',
      originalTimestamp: sample.timestamp,
      receivedAt: envelope.receivedAt,
      sourceIp: sample.src_ip,
      sourcePort: 37434,
      destinationIp: sample.dst_ip,
      destinationPort: 2222,
      protocol: 'ssh',
      sessionId: sample.session,
      message: sample.message,
      attributes: { sensor: 'untrusted-sensor', sourceId: 'forged' },
    });
  });
  it.each([
    ['cowrie.session.closed', 'connection'],
    ['cowrie.login.success', 'authentication'],
    ['cowrie.login.failed', 'authentication'],
    ['cowrie.command.input', 'command'],
    ['cowrie.command.failed', 'command'],
    ['cowrie.command.success', 'command'],
    ['cowrie.command.chpasswd', 'command'],
    ['cowrie.session.file_download', 'file activity'],
    ['cowrie.session.file_download.failed', 'file activity'],
    ['cowrie.session.file_upload', 'file activity'],
    ['cowrie.client.fingerprint', 'service interaction'],
    ['cowrie.client.kex', 'service interaction'],
    ['cowrie.client.kex_unexpected', 'service interaction'],
    ['cowrie.client.malformed_packet', 'service interaction'],
    ['cowrie.client.size', 'service interaction'],
    ['cowrie.client.var', 'service interaction'],
    ['cowrie.client.version', 'service interaction'],
    ['cowrie.new.event', 'other'],
    ['toString', 'other'],
  ])('categorizes %s', (eventid, category) => {
    const result = normalize({ ...sample, eventid, input: 'synthetic command', nested: [1, true] });
    expect(result.status).toBe('normalized');
    if (result.status === 'normalized')
      expect(result.event).toMatchObject({
        originalEventType: eventid,
        category,
        attributes: { input: 'synthetic command', nested: [1, true] },
      });
  });
  it('keeps absent fields null and preserves an offset timestamp', () => {
    const result = normalize({
      eventid: 'cowrie.login.failed',
      timestamp: '2026-06-23T16:15:26.253618+02:00',
      username: 'synthetic',
    });
    expect(result.status).toBe('normalized');
    if (result.status === 'normalized')
      expect(result.event).toMatchObject({
        occurredAt: '2026-06-23T14:15:26.253Z',
        sourceIp: null,
        sourcePort: null,
        destinationIp: null,
        destinationPort: null,
        protocol: null,
        sessionId: null,
        message: null,
        attributes: { username: 'synthetic' },
      });
    const missing = normalize({ eventid: 'cowrie.session.closed' });
    if (missing.status !== 'normalized') throw new Error('expected event');
    expect(missing.event.occurredAt).toBeNull();
    expect(missing.event.originalTimestamp).toBeNull();
  });
  it.each([
    null,
    [],
    'text',
    {},
    { eventid: '' },
    { ...sample, timestamp: '2026-06-23T14:15:26' },
    { ...sample, timestamp: '2026-02-30T14:15:26Z' },
    { ...sample, src_ip: 'bad' },
    { ...sample, dst_port: 65536 },
    { ...sample, session: 2 },
  ])('rejects invalid input without exposing it', (value) => {
    expect(normalize(value)).toEqual({ status: 'malformed', reason: 'invalid_cowrie_event' });
  });
  it('handles invalid JSON, invalid envelope, and unsupported source with fixed outcomes', () => {
    expect(adapter.normalize({ ...envelope, rawEvent: '{sensitive' })).toEqual({
      status: 'malformed',
      reason: 'invalid_cowrie_event',
    });
    expect(adapter.normalize({ ...envelope, eventId: 'invalid', rawEvent: JSON.stringify(sample) })).toEqual({
      status: 'malformed',
      reason: 'invalid_cowrie_event',
    });
    expect(adapter.normalize({ ...envelope, sourceType: 'opencanary' })).toEqual({
      status: 'unsupported',
      reason: 'unsupported_source',
    });
  });
});
