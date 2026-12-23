import { EventEmitter } from 'node:events';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { connect, type ChannelModel } from 'amqplib';
import { PUBLISH_LIMITS, RabbitPublisher } from '../src/modules/messaging/publisher.js';

vi.mock('amqplib', () => ({ connect: vi.fn() }));

class FakeChannel extends EventEmitter {
  callbacks: Array<(error: Error | null) => void> = [];
  messages: Array<{ body: Buffer; options: { messageId: string; mandatory: boolean; persistent: boolean } }> = [];
  writable = true;
  async assertExchange() {
    return {};
  }
  async assertQueue() {
    return {};
  }
  async bindQueue() {
    return {};
  }
  publish(
    _exchange: string,
    _key: string,
    body: Buffer,
    options: { messageId: string; mandatory: boolean; persistent: boolean },
    callback: (error: Error | null) => void,
  ) {
    this.messages.push({ body, options });
    this.callbacks.push(callback);
    return this.writable;
  }
}
class FakeConnection extends EventEmitter {
  constructor(readonly channel: FakeChannel) {
    super();
  }
  async createConfirmChannel() {
    return this.channel;
  }
  async close() {
    return;
  }
}
const event = {
  sourceId: 'cowrie-lab',
  sourceType: 'cowrie',
  receivedAt: '2026-01-01T00:00:00.000Z',
  rawEvent: '{"raw":true}',
};
const options = { hostname: 'rabbitmq', port: 5672, username: 'test', password: 'synthetic', vhost: 'hia' };
let channel: FakeChannel;
let publisher: RabbitPublisher;

beforeEach(async () => {
  channel = new FakeChannel();
  vi.mocked(connect).mockResolvedValue(new FakeConnection(channel) as unknown as ChannelModel);
  publisher = new RabbitPublisher(options);
  publisher.start();
  await vi.waitFor(() => expect(publisher.isReady()).toBe(true));
});
afterEach(async () => {
  await publisher.close();
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe('RabbitPublisher', () => {
  it('preserves the raw envelope and waits for a persistent, routable confirmation', async () => {
    let settled = false;
    const result = publisher.accept(event).then(() => {
      settled = true;
    });
    await Promise.resolve();
    expect(settled).toBe(false);
    const message = channel.messages[0]!;
    expect(message.options).toMatchObject({ mandatory: true, persistent: true });
    expect(JSON.parse(message.body.toString())).toEqual({ version: 1, eventId: message.options.messageId, ...event });
    channel.callbacks[0]!(null);
    await expect(result).resolves.toBeUndefined();
  });
  it('sends the position in the log along', async () => {
    const result = publisher.accept({ ...event, logOffset: 0 });
    expect(JSON.parse(channel.messages[0]!.body.toString())).toMatchObject({ logOffset: 0 });
    channel.callbacks[0]!(null);
    await result;
  });
  it('rejects a negative confirmation and an unroutable return', async () => {
    const first = publisher.accept(event);
    channel.callbacks[0]!(new Error('nack'));
    await expect(first).rejects.toThrow();
    const second = publisher.accept(event);
    channel.emit('return', { properties: { messageId: channel.messages[1]!.options.messageId } });
    channel.callbacks[1]!(null);
    await expect(second).rejects.toThrow();
  });
  it('rejects a timed-out confirmation and marks the channel unavailable', async () => {
    vi.useFakeTimers();
    const result = publisher.accept(event);
    const rejection = expect(result).rejects.toThrow();
    await vi.advanceTimersByTimeAsync(PUBLISH_LIMITS.timeoutMs);
    await rejection;
    expect(publisher.isReady()).toBe(false);
  });
  it('rejects additional work while backpressured and resumes on drain', async () => {
    channel.writable = false;
    const first = publisher.accept(event);
    await expect(publisher.accept(event)).rejects.toThrow();
    channel.callbacks[0]!(null);
    await first;
    channel.emit('drain');
    channel.writable = true;
    const next = publisher.accept(event);
    channel.callbacks[1]!(null);
    await expect(next).resolves.toBeUndefined();
  });
  it('bounds pending messages and rejects all on channel loss', async () => {
    const results = Array.from({ length: PUBLISH_LIMITS.pending }, () => publisher.accept(event));
    const rejection = Promise.all(results.map((result) => expect(result).rejects.toThrow()));
    await expect(publisher.accept(event)).rejects.toThrow();
    channel.emit('close');
    await rejection;
    expect(publisher.isReady()).toBe(false);
  });
  it('reconnects after the active channel closes', async () => {
    vi.useFakeTimers();
    const replacement = new FakeChannel();
    vi.mocked(connect).mockResolvedValue(new FakeConnection(replacement) as unknown as ChannelModel);
    channel.emit('close');
    await vi.advanceTimersByTimeAsync(PUBLISH_LIMITS.reconnectMs);
    expect(publisher.isReady()).toBe(true);
    const result = publisher.accept(event);
    replacement.callbacks[0]!(null);
    await expect(result).resolves.toBeUndefined();
  });
});
