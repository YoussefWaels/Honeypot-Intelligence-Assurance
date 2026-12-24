import { z } from 'zod';
import type { RawEnvelope } from '../database/repository.js';
import type { EventAdapter, NormalizationOutcome } from './adapter.js';
import { commonEventSchema, type CommonEvent } from './model.js';

// IDs from the pinned OpenCanary logger and its configured HTTP and FTP services.
const types: Readonly<Record<number, { category: CommonEvent['category']; protocol: string }>> = Object.freeze({
  2000: { category: 'authentication', protocol: 'ftp' },
  2001: { category: 'authentication', protocol: 'ftp' },
  3000: { category: 'service interaction', protocol: 'http' },
  3001: { category: 'authentication', protocol: 'http' },
  3002: { category: 'service interaction', protocol: 'http' },
  3003: { category: 'service interaction', protocol: 'http' },
});
const sourceSchema = z
  .object({
    logtype: z.number().int().nonnegative().safe(),
    utc_time: z.string().min(1).nullish(),
    local_time: z.string().min(1).nullish(),
    local_time_adjusted: z.string().min(1).nullish(),
    src_host: z.string().nullish(),
    dst_host: z.string().nullish(),
    src_port: z.number().int().min(-1).max(65535).nullish(),
    dst_port: z.number().int().min(-1).max(65535).nullish(),
    logdata: z.record(z.string(), z.json()).nullish(),
  })
  .catchall(z.json());
const utcFormat = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}$/;

export class OpenCanaryAdapter implements EventAdapter {
  normalize(raw: Readonly<RawEnvelope>): NormalizationOutcome {
    if (raw.sourceType !== 'opencanary') return { status: 'unsupported', reason: 'unsupported_source' };
    try {
      const parsed = sourceSchema.safeParse(JSON.parse(raw.rawEvent) as unknown);
      if (!parsed.success) return { status: 'malformed', reason: 'invalid_opencanary_event' };
      const source = parsed.data;
      let occurredAt: string | null = null;
      if (source.utc_time != null) {
        const iso = source.utc_time.replace(' ', 'T') + 'Z';
        if (!utcFormat.test(source.utc_time) || !z.iso.datetime({ precision: 6 }).safeParse(iso).success) {
          return { status: 'malformed', reason: 'invalid_opencanary_event' };
        }
        const date = new Date(iso);
        if (!Number.isFinite(date.getTime())) return { status: 'malformed', reason: 'invalid_opencanary_event' };
        occurredAt = date.toISOString();
      }
      const mapping = Object.hasOwn(types, source.logtype) ? types[source.logtype] : undefined;
      // Startup messages use logdata.msg.logdata; other structured details remain attributes.
      const msg = source.logdata?.msg;
      const startupMessage =
        source.logtype === 1001 &&
        msg &&
        typeof msg === 'object' &&
        !Array.isArray(msg) &&
        typeof msg.logdata === 'string'
          ? msg.logdata
          : null;
      const event = commonEventSchema.safeParse({
        rawEventId: raw.eventId,
        instanceId: raw.sourceId,
        honeypotType: raw.sourceType,
        originalEventType: String(source.logtype),
        category: mapping?.category ?? 'other',
        occurredAt,
        originalTimestamp: source.utc_time ?? source.local_time_adjusted ?? source.local_time ?? null,
        receivedAt: raw.receivedAt,
        sourceIp: source.src_host || null,
        destinationIp: source.dst_host || null,
        sourcePort: source.src_port == null || source.src_port === -1 ? null : source.src_port,
        destinationPort: source.dst_port == null || source.dst_port === -1 ? null : source.dst_port,
        protocol: mapping?.protocol ?? null,
        sessionId: null,
        message: startupMessage,
        attributes: source,
      });
      return event.success
        ? { status: 'normalized', event: event.data }
        : { status: 'malformed', reason: 'invalid_opencanary_event' };
    } catch {
      return { status: 'malformed', reason: 'invalid_opencanary_event' };
    }
  }
}
