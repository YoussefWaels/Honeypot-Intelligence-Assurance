import { randomUUID } from 'node:crypto';
import { connect, type ChannelModel, type ConfirmChannel, type Message } from 'amqplib';
import type { IngestedEvent, IngestionSink } from '../ingestion/sink.js';

export const RAW_TOPOLOGY = Object.freeze({ exchange: 'hia.raw.exchange', queue: 'hia.raw.events', routingKey: 'raw' });
export const PUBLISH_LIMITS = Object.freeze({
  pending: 32,
  timeoutMs: 5000,
  reconnectMs: 2000,
  queueBytes: 64 * 1024 * 1024,
});

export interface MessagingOptions {
  readonly hostname: string;
  readonly port: number;
  readonly username: string;
  readonly password: string;
  readonly vhost: string;
  /** Reserved for isolated verification, never sourced from untrusted requests. */
  readonly topology?: { readonly exchange: string; readonly queue: string; readonly routingKey: string };
}

interface Pending {
  returned: boolean;
  finish(error?: Error): void;
}

/** A confirmed publish is durable and routable, but a lost confirmation is ambiguous. */
export class RabbitPublisher implements IngestionSink {
  private connection?: ChannelModel;
  private channel?: ConfirmChannel;
  private connecting = false;
  private stopped = true;
  private blocked = false;
  private retry?: NodeJS.Timeout;
  private readonly pending = new Map<string, Pending>();
  private readonly topology: { readonly exchange: string; readonly queue: string; readonly routingKey: string };

  constructor(private readonly options: MessagingOptions) {
    this.topology = options.topology ?? RAW_TOPOLOGY;
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    void this.reconnect();
  }

  isReady(): boolean {
    return !!this.channel && !this.blocked && !this.stopped;
  }

  private schedule(): void {
    if (this.stopped || this.retry) return;
    this.retry = setTimeout(() => {
      this.retry = undefined;
      void this.reconnect();
    }, PUBLISH_LIMITS.reconnectMs);
    this.retry.unref();
  }

  private lost(channel?: ConfirmChannel): void {
    if (channel && this.channel !== channel) return;
    const connection = this.connection;
    this.channel = undefined;
    this.connection = undefined;
    this.blocked = false;
    for (const pending of [...this.pending.values()]) pending.finish(new Error('Messaging unavailable'));
    if (connection) void connection.close().catch(() => {});
    this.schedule();
  }

  private async reconnect(): Promise<void> {
    if (this.stopped || this.connecting || this.channel) return;
    this.connecting = true;
    let connection: ChannelModel | undefined;
    try {
      connection = await connect(
        {
          protocol: 'amqp',
          hostname: this.options.hostname,
          port: this.options.port,
          username: this.options.username,
          password: this.options.password,
          vhost: this.options.vhost,
          heartbeat: 10,
        },
        { timeout: PUBLISH_LIMITS.timeoutMs },
      );
      // Register handlers before issuing protocol operations; never log broker-supplied error details.
      connection.on('error', () => {});
      connection.on('close', () => {
        if (this.connection === connection) this.lost();
      });
      const channel = await connection.createConfirmChannel();
      channel.on('error', () => {});
      channel.on('close', () => this.lost(channel));
      channel.on('drain', () => {
        if (this.channel === channel) this.blocked = false;
      });
      channel.on('return', (message: Message) => {
        const id = message.properties.messageId;
        if (id) {
          const pending = this.pending.get(id);
          if (pending) pending.returned = true;
        }
      });
      await channel.assertExchange(this.topology.exchange, 'direct', { durable: true });
      await channel.assertQueue(this.topology.queue, {
        durable: true,
        arguments: {
          'x-max-length-bytes': PUBLISH_LIMITS.queueBytes,
          'x-overflow': 'reject-publish',
        },
      });
      await channel.bindQueue(this.topology.queue, this.topology.exchange, this.topology.routingKey);
      if (this.stopped) {
        await connection.close();
        return;
      }
      this.connection = connection;
      this.channel = channel;
    } catch {
      if (connection) void connection.close().catch(() => {});
      this.schedule();
    } finally {
      this.connecting = false;
    }
  }

  async accept(event: IngestedEvent): Promise<void> {
    const channel = this.channel;
    if (!channel || this.stopped || this.blocked || this.pending.size >= PUBLISH_LIMITS.pending) {
      throw new Error('Messaging unavailable');
    }
    const id = randomUUID();
    const body = Buffer.from(
      JSON.stringify({
        version: 1,
        eventId: id,
        sourceId: event.sourceId,
        sourceType: event.sourceType,
        receivedAt: event.receivedAt,
        rawEvent: event.rawEvent,
        logOffset: event.logOffset,
      }),
      'utf8',
    );
    return new Promise<void>((resolve, reject) => {
      let finished = false;
      const finish = (error?: Error): void => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        this.pending.delete(id);
        if (error) reject(error);
        else resolve();
      };
      const timer = setTimeout(() => {
        finish(new Error('Publish confirmation timed out'));
        this.lost(channel);
      }, PUBLISH_LIMITS.timeoutMs);
      const pending: Pending = { returned: false, finish };
      this.pending.set(id, pending);
      try {
        const writable = channel.publish(
          this.topology.exchange,
          this.topology.routingKey,
          body,
          { persistent: true, mandatory: true, contentType: 'application/json', messageId: id },
          (error) =>
            finish(error || pending.returned ? new Error('Publish was not confirmed and routable') : undefined),
        );
        if (!writable) this.blocked = true;
      } catch {
        finish(new Error('Publish failed'));
        this.lost(channel);
      }
    });
  }

  async close(): Promise<void> {
    this.stopped = true;
    if (this.retry) clearTimeout(this.retry);
    this.retry = undefined;
    const connection = this.connection;
    this.channel = undefined;
    this.connection = undefined;
    for (const pending of [...this.pending.values()]) pending.finish(new Error('Messaging shutting down'));
    if (connection) await connection.close().catch(() => {});
  }
}
