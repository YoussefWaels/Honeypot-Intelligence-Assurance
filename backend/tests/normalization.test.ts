import { describe, expect, it } from 'vitest';
import { commonEventSchema, eventCategories } from '../src/modules/normalization/model.js';
import type { EventAdapter } from '../src/modules/normalization/adapter.js';

const event = {
  rawEventId: 'c9f6f5d8-795c-4a1f-90ec-a2e32a327fd4',
  instanceId: 'lab',
  honeypotType: 'test',
  originalEventType: null,
  category: 'other',
  occurredAt: null,
  originalTimestamp: null,
  receivedAt: '2026-01-02T03:04:05.000Z',
  sourceIp: null,
  sourcePort: null,
  destinationIp: null,
  destinationPort: null,
  protocol: null,
  sessionId: null,
  message: null,
  attributes: {},
};
describe('common event model', () => {
  it('accepts missing source fields and every agreed category', () => {
    for (const category of eventCategories)
      expect(commonEventSchema.safeParse({ ...event, category }).success).toBe(true);
  });
  it('accepts valid network addresses, nested JSON and original timestamp', () => {
    expect(
      commonEventSchema.safeParse({
        ...event,
        sourceIp: '2001:db8::1',
        destinationIp: '192.0.2.1',
        sourcePort: 0,
        destinationPort: 65535,
        occurredAt: '2026-01-02T03:04:05.000Z',
        originalTimestamp: '2026-01-02T05:04:05+02:00',
        attributes: { nested: [1, null, true] },
      }).success,
    ).toBe(true);
  });
  it('rejects invalid values, missing fields and non-UTC canonical timestamps', () => {
    for (const change of [
      { category: 'unknown' },
      { sourceIp: '192.0.2.0/24' },
      { sourcePort: 65536 },
      { destinationPort: -1 },
      { occurredAt: '2026-01-02T05:04:05+02:00' },
      { receivedAt: 'bad' },
      { rawEventId: 'bad' },
      { instanceId: '' },
      { attributes: [] },
      { message: undefined },
      { extra: true },
    ]) {
      expect(commonEventSchema.safeParse({ ...event, ...change }).success).toBe(false);
    }
  });
  it('allows adapters to report unsupported and malformed inputs without events', () => {
    const adapter: EventAdapter = {
      normalize: (raw) =>
        raw.rawEvent ? { status: 'unsupported', reason: 'type' } : { status: 'malformed', reason: 'empty' },
    };
    const raw = {
      version: 1,
      eventId: event.rawEventId,
      sourceId: 'lab',
      sourceType: 'test',
      receivedAt: event.receivedAt,
      rawEvent: '',
    };
    expect(adapter.normalize(raw).status).toBe('malformed');
    expect(adapter.normalize({ ...raw, rawEvent: '{}' }).status).toBe('unsupported');
  });
});
