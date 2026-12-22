import { connect, type Channel, type ChannelModel, type ConsumeMessage } from 'amqplib';
import { z } from 'zod';
import { PublicationConflictError, type RawEnvelope } from '../database/repository.js';
import { RAW_TOPOLOGY, type MessagingOptions } from './publisher.js';

export const CONSUMER_LIMITS = Object.freeze({ prefetch: 1, reconnectMs: 5000, retryMinMs: 5000, retryMaxMs: 30000 });
const envelopeSchema = z.object({
  version: z.literal(1), eventId: z.string().uuid(),
  sourceId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/),
  sourceType: z.string().regex(/^[a-z][a-z0-9_-]{0,31}$/),
  receivedAt: z.iso.datetime(), rawEvent: z.string().refine((s) => Buffer.byteLength(s, 'utf8') <= 262144),
});
export interface EventStore { insert(event: RawEnvelope): Promise<'inserted' | 'duplicate'> }
export interface ConsumerLog { info(message: string): void; error(message: string): void; warn(message: string): void }

export function parseEnvelope(message: ConsumeMessage): RawEnvelope | undefined {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(message.content);
    const result = envelopeSchema.safeParse(JSON.parse(text));
    if (!result.success || message.properties.messageId !== result.data.eventId) return undefined;
    JSON.parse(result.data.rawEvent);
    return result.data;
  } catch { return undefined; }
}

/** One unacknowledged delivery at a time. Poison messages remain on the broker. */
export class RawEventConsumer {
  private state: 'connecting' | 'ready' | 'backoff' | 'paused' | 'stopped' = 'stopped';
  getStatus() { return this.state; }
  private connection?: ChannelModel;
  private channel?: Channel;
  private retry?: NodeJS.Timeout;
  private wake?: () => void;
  private backoff?: NodeJS.Timeout;
  private stopped = true;
  private connecting = false;
  private halted = false;
  private tag?: string;
  private active?: Promise<void>;
  constructor(private readonly options: MessagingOptions, private readonly store: EventStore, private readonly log: ConsumerLog) {}
  start(): void { if (!this.stopped) return; this.stopped = false; this.state = 'connecting'; void this.connect(); }
  private schedule(): void {
    if (this.stopped || this.halted || this.retry) return;
    this.state = 'connecting';
    this.retry = setTimeout(() => { this.retry = undefined; void this.connect(); }, CONSUMER_LIMITS.reconnectMs);
    this.retry.unref();
  }
  private async connect(): Promise<void> {
    if (this.stopped || this.halted || this.connecting || this.connection) return;
    this.connecting = true;
    let connection: ChannelModel | undefined;
    try {
      await this.active;
      if (this.stopped) return;
      connection = await connect({ protocol: 'amqp', hostname: this.options.hostname, port: this.options.port,
        username: this.options.username, password: this.options.password, vhost: this.options.vhost, heartbeat: 10 }, { timeout: 5000 });
      connection.on('error', () => {});
      connection.on('close', () => { if (this.connection === connection) { this.connection = undefined; this.channel = undefined; this.schedule(); } });
      const channel = await connection.createChannel();
      channel.on('error', () => {});
      channel.on('close', () => { if (this.channel === channel) { this.channel = undefined; void connection?.close().catch(() => {}); } });
      await channel.prefetch(CONSUMER_LIMITS.prefetch);
      if (this.stopped) { await connection.close(); return; }
      this.connection = connection; this.channel = channel;
      const { consumerTag } = await channel.consume(this.options.topology?.queue ?? RAW_TOPOLOGY.queue, (message) => {
        if (!message) { this.log.error('Broker cancelled raw-event consumer'); void connection?.close().catch(() => {}); return; }
        this.active = this.handle(channel, message).finally(() => { this.active = undefined; });
      }, { noAck: false });
      this.tag = consumerTag;
      if (!this.stopped && this.channel === channel && !this.halted && !this.backoff) this.state = 'ready';
      this.log.info('Raw-event consumer connected');
    } catch {
      this.log.warn('Raw-event consumer connection unavailable');
      if (this.connection === connection) { this.connection = undefined; this.channel = undefined; }
      if (connection) await connection.close().catch(() => {});
      this.schedule();
    } finally { this.connecting = false; }
  }
  private async pause(channel: Channel, message: ConsumeMessage): Promise<void> {
    this.halted = true;
    this.state = 'paused';
    this.log.error('Raw-event consumer paused with an unacknowledged invalid or conflicting message; operator intervention required');
    await channel.cancel(this.tag ?? message.fields.consumerTag).catch(() => {});
  }
  private async handle(channel: Channel, message: ConsumeMessage): Promise<void> {
    const event = parseEnvelope(message);
    if (!event) { await this.pause(channel, message); return; }
    let delay: number = CONSUMER_LIMITS.retryMinMs;
    while (!this.stopped && this.channel === channel) {
      try {
        await this.store.insert(event);
        if (!this.stopped && this.channel === channel) this.state = 'ready';
        if (!this.stopped && this.channel === channel) channel.ack(message);
        return;
      } catch (error) {
        if (this.stopped || this.channel !== channel) return;
        if (error instanceof PublicationConflictError) { await this.pause(channel, message); return; }
        this.state = 'backoff';
        this.log.warn('Raw-event persistence unavailable; retaining delivery and retrying');
        await new Promise<void>((resolve) => {
          this.wake = resolve;
          this.backoff = setTimeout(() => { this.backoff = undefined; this.wake = undefined; resolve(); }, delay);
        });
        delay = Math.min(delay * 2, CONSUMER_LIMITS.retryMaxMs);
      }
    }
  }
  async close(): Promise<void> {
    this.stopped = true;
    this.state = 'stopped';
    if (this.retry) clearTimeout(this.retry);
    this.retry = undefined;
    if (this.backoff) clearTimeout(this.backoff);
    this.backoff = undefined; this.wake?.(); this.wake = undefined;
    const connection = this.connection; this.connection = undefined; this.channel = undefined;
    if (connection) await connection.close().catch(() => {});
    await this.active;
  }
}
