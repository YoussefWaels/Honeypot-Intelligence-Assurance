import { z } from 'zod';
import type { RawEnvelope } from '../database/repository.js';
import type { EventAdapter, NormalizationOutcome } from './adapter.js';
import { commonEventSchema, type CommonEvent } from './model.js';

const categories: Readonly<Record<string, CommonEvent['category']>> = Object.freeze({
  'cowrie.session.connect': 'connection',
  'cowrie.session.closed': 'connection',
  'cowrie.login.success': 'authentication',
  'cowrie.login.failed': 'authentication',
  'cowrie.command.input': 'command',
  'cowrie.command.failed': 'command',
  'cowrie.command.success': 'command',
  'cowrie.command.chpasswd': 'command',
  'cowrie.session.file_download': 'file activity',
  'cowrie.session.file_download.failed': 'file activity',
  'cowrie.session.file_upload': 'file activity',
  'cowrie.client.fingerprint': 'service interaction',
  'cowrie.client.kex': 'service interaction',
  'cowrie.client.kex_unexpected': 'service interaction',
  'cowrie.client.malformed_packet': 'service interaction',
  'cowrie.client.size': 'service interaction',
  'cowrie.client.var': 'service interaction',
  'cowrie.client.version': 'service interaction',
});

const optionalText = z.string().min(1).nullish();
const sourceSchema = z
  .object({
    eventid: z.string().min(1),
    timestamp: z.iso.datetime({ offset: true }).nullish(),
    src_ip: optionalText,
    src_port: z.number().int().min(0).max(65535).nullish(),
    dst_ip: optionalText,
    dst_port: z.number().int().min(0).max(65535).nullish(),
    protocol: optionalText,
    session: optionalText,
    message: z.string().nullish(),
  })
  .catchall(z.json());

export class CowrieAdapter implements EventAdapter {
  normalize(raw: Readonly<RawEnvelope>): NormalizationOutcome {
    if (raw.sourceType !== 'cowrie') return { status: 'unsupported', reason: 'unsupported_source' };
    try {
      const parsed = sourceSchema.safeParse(JSON.parse(raw.rawEvent) as unknown);
      if (!parsed.success) return { status: 'malformed', reason: 'invalid_cowrie_event' };
      const source = parsed.data;
      const occurrence = source.timestamp == null ? null : new Date(source.timestamp);
      if (occurrence && !Number.isFinite(occurrence.getTime()))
        return { status: 'malformed', reason: 'invalid_cowrie_event' };
      const event = commonEventSchema.safeParse({
        rawEventId: raw.eventId,
        instanceId: raw.sourceId,
        honeypotType: raw.sourceType,
        originalEventType: source.eventid,
        category: Object.hasOwn(categories, source.eventid) ? categories[source.eventid] : 'other',
        occurredAt: occurrence?.toISOString() ?? null,
        originalTimestamp: source.timestamp ?? null,
        receivedAt: raw.receivedAt,
        sourceIp: source.src_ip ?? null,
        sourcePort: source.src_port ?? null,
        destinationIp: source.dst_ip ?? null,
        destinationPort: source.dst_port ?? null,
        protocol: source.protocol ?? null,
        sessionId: source.session ?? null,
        message: source.message ?? null,
        attributes: source,
      });
      return event.success
        ? { status: 'normalized', event: event.data }
        : { status: 'malformed', reason: 'invalid_cowrie_event' };
    } catch {
      return { status: 'malformed', reason: 'invalid_cowrie_event' };
    }
  }
}
