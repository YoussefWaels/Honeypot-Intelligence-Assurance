import { describe, it, expect, vi } from 'vitest';
import type { Channel, ConsumeMessage } from 'amqplib';
import { RawEventConsumer, CONSUMER_LIMITS } from '../src/modules/messaging/consumer.js';
import { PublicationConflictError } from '../src/modules/database/repository.js';

const event = { version: 1, eventId: '0d3d6e53-7f1a-4cce-8551-cb1b5924a19b', sourceId: 'synthetic', sourceType: 'cowrie', receivedAt: '2026-01-02T00:00:00.000Z', rawEvent: '{  "x": 1 }' };
const message = (body: unknown = event) => ({ content: Buffer.from(JSON.stringify(body)), properties: { messageId: event.eventId }, fields: { consumerTag: 'test' } }) as ConsumeMessage;
const log = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
function fixture(insert: (envelope: typeof event) => Promise<'inserted' | 'duplicate'>) {
  const channel = { ack: vi.fn(), cancel: vi.fn().mockResolvedValue({}) } as unknown as Channel;
  const consumer = new RawEventConsumer({ hostname: 'test', port: 5672, username: 'test', password: 'test', vhost: 'test' }, { insert }, log);
  const internal = consumer as unknown as { channel: Channel; stopped: boolean; handle: (c: Channel, m: ConsumeMessage) => Promise<void> };
  internal.channel = channel; internal.stopped = false;
  return { channel, consumer, internal };
}
describe('raw event consumer', () => {
  it('acknowledges only after storage succeeds and preserves the envelope', async () => {
    let complete!: (result: 'inserted') => void;
    const insert = vi.fn(() => new Promise<'inserted'>((resolve) => { complete = resolve; }));
    const { channel, internal } = fixture(insert);
    const work = internal.handle(channel, message());
    expect(channel.ack).not.toHaveBeenCalled(); expect(insert).toHaveBeenCalledWith(event);
    complete('inserted'); await work; expect(channel.ack).toHaveBeenCalledTimes(1);
  });
  it('passes malformed source JSON to durable processing instead of treating it as an invalid envelope', async () => {
    const insert = vi.fn().mockResolvedValue('inserted');
    const { channel, internal } = fixture(insert);
    const malformed = { ...event, rawEvent: '{invalid' };
    await internal.handle(channel, message(malformed));
    expect(insert).toHaveBeenCalledWith(malformed);
    expect(channel.ack).toHaveBeenCalledTimes(1);
  });
  it('acknowledges an idempotent redelivery', async () => {
    const { channel, internal } = fixture(async () => 'duplicate');
    await internal.handle(channel, message()); expect(channel.ack).toHaveBeenCalledTimes(1);
  });
  it('pauses without acknowledging invalid or conflicting events', async () => {
    const invalid = fixture(vi.fn()); await invalid.internal.handle(invalid.channel, message({ ...event, version: 2 }));
    expect(invalid.consumer.getStatus()).toBe('paused'); expect(invalid.channel.ack).not.toHaveBeenCalled(); expect(invalid.channel.cancel).toHaveBeenCalledTimes(1);
    const conflict = fixture(async () => { throw new PublicationConflictError(); });
    await conflict.internal.handle(conflict.channel, message());
    expect(conflict.channel.ack).not.toHaveBeenCalled(); expect(conflict.channel.cancel).toHaveBeenCalledTimes(1);
  });
  it('does not report backoff after shutdown during a failed insert', async () => {
    let fail!: (error: Error) => void;
    const { channel, internal, consumer } = fixture(() => new Promise((_resolve, reject) => { fail = reject; }));
    const work = internal.handle(channel, message());
    await consumer.close();
    fail(new Error('offline')); await work;
    expect(consumer.getStatus()).toBe('stopped'); expect(channel.ack).not.toHaveBeenCalled();
  });
  it('backs off on temporary database failure before acknowledging recovery', async () => {
    vi.useFakeTimers();
    try {
      const insert = vi.fn().mockRejectedValueOnce(new Error('offline')).mockResolvedValue('inserted');
      const { channel, internal, consumer } = fixture(insert); const work = internal.handle(channel, message());
      await vi.advanceTimersByTimeAsync(CONSUMER_LIMITS.retryMinMs - 1);
      expect(channel.ack).not.toHaveBeenCalled(); expect(insert).toHaveBeenCalledTimes(1);
      expect(consumer.getStatus()).toBe('backoff');
      await vi.advanceTimersByTimeAsync(1); await work;
      expect(consumer.getStatus()).toBe('ready'); expect(insert).toHaveBeenCalledTimes(2); expect(channel.ack).toHaveBeenCalledTimes(1);
      expect(CONSUMER_LIMITS.prefetch).toBe(1); expect(CONSUMER_LIMITS.retryMaxMs).toBe(30000);
    } finally { vi.useRealTimers(); }
  });
});
