import { describe, it, expect, vi } from 'vitest';
import type { Channel, ConsumeMessage } from 'amqplib';
import { RawEventConsumer, CONSUMER_LIMITS, type EventStore } from '../src/modules/messaging/consumer.js';
import { PublicationConflictError } from '../src/modules/database/repository.js';

const event = {
  version: 1,
  eventId: '0d3d6e53-7f1a-4cce-8551-cb1b5924a19b',
  sourceId: 'synthetic',
  sourceType: 'cowrie',
  receivedAt: '2026-01-02T00:00:00.000Z',
  rawEvent: '{  "x": 1 }',
};
const message = (body: unknown = event) =>
  ({
    content: Buffer.from(JSON.stringify(body)),
    properties: { messageId: event.eventId },
    fields: { consumerTag: 'test' },
  }) as ConsumeMessage;
const log = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
function fixture(
  insert: (envelope: typeof event) => Promise<'inserted' | 'duplicate'>,
  quarantine = vi.fn<EventStore['quarantine']>().mockResolvedValue(undefined),
) {
  const channel = { ack: vi.fn(), cancel: vi.fn().mockResolvedValue({}) } as unknown as Channel;
  const consumer = new RawEventConsumer(
    { hostname: 'test', port: 5672, username: 'test', password: 'test', vhost: 'test' },
    { insert, quarantine },
    log,
  );
  const internal = consumer as unknown as {
    channel: Channel;
    stopped: boolean;
    handle: (c: Channel, m: ConsumeMessage) => Promise<void>;
  };
  internal.channel = channel;
  internal.stopped = false;
  return { channel, consumer, internal, quarantine };
}
describe('raw event consumer', () => {
  it('acknowledges only after storage succeeds and preserves the envelope', async () => {
    let complete!: (result: 'inserted') => void;
    const insert = vi.fn(
      () =>
        new Promise<'inserted'>((resolve) => {
          complete = resolve;
        }),
    );
    const { channel, internal } = fixture(insert);
    const work = internal.handle(channel, message());
    expect(channel.ack).not.toHaveBeenCalled();
    expect(insert).toHaveBeenCalledWith(event);
    complete('inserted');
    await work;
    expect(channel.ack).toHaveBeenCalledTimes(1);
  });
  it('passes malformed source JSON to durable processing instead of treating it as an invalid envelope', async () => {
    const insert = vi.fn().mockResolvedValue('inserted');
    const { channel, internal } = fixture(insert);
    const malformed = { ...event, rawEvent: '{invalid' };
    await internal.handle(channel, message(malformed));
    expect(insert).toHaveBeenCalledWith(malformed);
    expect(channel.ack).toHaveBeenCalledTimes(1);
  });
  it('passes on the position in the log, and refuses one that is not a position', async () => {
    const insert = vi.fn().mockResolvedValue('inserted');
    const { channel, internal, quarantine } = fixture(insert);
    await internal.handle(channel, message({ ...event, logOffset: 0 }));
    expect(insert).toHaveBeenCalledExactlyOnceWith({ ...event, logOffset: 0 });
    await internal.handle(channel, message({ ...event, logOffset: -1 }));
    expect(insert).toHaveBeenCalledTimes(1);
    expect(quarantine).toHaveBeenCalledTimes(1);
  });
  it('acknowledges an idempotent redelivery', async () => {
    const { channel, internal } = fixture(async () => 'duplicate');
    await internal.handle(channel, message());
    expect(channel.ack).toHaveBeenCalledTimes(1);
  });
  it('quarantines invalid, conflicting and unpersistable messages, then continues with valid events', async () => {
    const next = { ...event, eventId: 'b7e6c1b0-6f1c-4d57-9a53-0f7a3c1f2d11' };
    const valid = { ...message(next), properties: { messageId: next.eventId } } as ConsumeMessage;
    const cases = [
      { reason: 'invalid_envelope', bad: message({ ...event, version: 2 }), failure: undefined },
      {
        reason: 'invalid_envelope',
        bad: { ...message(), content: Buffer.from([0xff, 0x00, 0x7b]) } as ConsumeMessage,
        failure: undefined,
      },
      { reason: 'publication_conflict', bad: message(), failure: new PublicationConflictError() },
      { reason: 'unpersistable_envelope', bad: message(), failure: Object.assign(new Error('nul'), { code: '22P05' }) },
    ];
    for (const { reason, bad, failure } of cases) {
      const insert = vi.fn().mockResolvedValue('inserted');
      if (failure) insert.mockRejectedValueOnce(failure);
      const { channel, internal, consumer, quarantine } = fixture(insert);
      await internal.handle(channel, bad);
      expect(quarantine).toHaveBeenCalledExactlyOnceWith({ content: bad.content, messageId: event.eventId, reason });
      expect(channel.ack).toHaveBeenLastCalledWith(bad);
      await internal.handle(channel, valid);
      expect(insert).toHaveBeenLastCalledWith(next);
      expect(channel.ack).toHaveBeenLastCalledWith(valid);
      expect(channel.cancel).not.toHaveBeenCalled();
      expect(consumer.getStatus()).toBe('ready');
    }
  });
  it('acknowledges a rejected message only after its quarantine write succeeds, without storing it as an event', async () => {
    vi.useFakeTimers();
    try {
      const insert = vi.fn().mockRejectedValue(new PublicationConflictError());
      const { channel, internal, consumer, quarantine } = fixture(
        insert,
        vi.fn<EventStore['quarantine']>().mockRejectedValueOnce(new Error('offline')).mockResolvedValue(undefined),
      );
      const work = internal.handle(channel, message());
      await vi.advanceTimersByTimeAsync(CONSUMER_LIMITS.retryMinMs - 1);
      expect(channel.ack).not.toHaveBeenCalled();
      expect(consumer.getStatus()).toBe('backoff');
      await vi.advanceTimersByTimeAsync(1);
      await work;
      expect(quarantine).toHaveBeenCalledTimes(2);
      expect(insert).toHaveBeenCalledTimes(1);
      expect(channel.ack).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });
  it('logs only a fixed reason for quarantined messages', async () => {
    log.warn.mockClear();
    const { channel, internal } = fixture(vi.fn());
    await internal.handle(channel, message({ ...event, version: 2, rawEvent: 'private payload' }));
    expect(log.warn.mock.calls).toEqual([['Message quarantined: invalid_envelope']]);
  });
  it('does not report backoff after shutdown during a failed insert', async () => {
    let fail!: (error: Error) => void;
    const { channel, internal, consumer } = fixture(
      () =>
        new Promise((_resolve, reject) => {
          fail = reject;
        }),
    );
    const work = internal.handle(channel, message());
    await consumer.close();
    fail(new Error('offline'));
    await work;
    expect(consumer.getStatus()).toBe('stopped');
    expect(channel.ack).not.toHaveBeenCalled();
  });
  it('backs off on temporary database failure before acknowledging recovery', async () => {
    vi.useFakeTimers();
    try {
      const insert = vi.fn().mockRejectedValueOnce(new Error('offline')).mockResolvedValue('inserted');
      const { channel, internal, consumer, quarantine } = fixture(insert);
      const work = internal.handle(channel, message());
      await vi.advanceTimersByTimeAsync(CONSUMER_LIMITS.retryMinMs - 1);
      expect(channel.ack).not.toHaveBeenCalled();
      expect(insert).toHaveBeenCalledTimes(1);
      expect(consumer.getStatus()).toBe('backoff');
      await vi.advanceTimersByTimeAsync(1);
      await work;
      expect(consumer.getStatus()).toBe('ready');
      expect(insert).toHaveBeenCalledTimes(2);
      expect(channel.ack).toHaveBeenCalledTimes(1);
      expect(quarantine).not.toHaveBeenCalled();
      expect(CONSUMER_LIMITS.prefetch).toBe(1);
      expect(CONSUMER_LIMITS.retryMaxMs).toBe(30000);
    } finally {
      vi.useRealTimers();
    }
  });
});
