import { z } from 'zod';

export const INGESTION_LIMITS = {
  requestBytes: 8 * 1024 * 1024,
  concurrentRequests: 2,
  concurrentPublishes: 16,
  requestDeadlineMs: 60_000,
  eventBytes: 256 * 1024,
} as const;

export const batchSchema = z.array(z.unknown()).min(1);

export const recordSchema = z.object({
  raw_event: z.string().superRefine((rawEvent, context) => {
    if (Buffer.byteLength(rawEvent, 'utf8') > INGESTION_LIMITS.eventBytes) {
      context.addIssue({ code: 'custom', message: 'event_too_large' });
      return;
    }

    try {
      JSON.parse(rawEvent);
    } catch {
      context.addIssue({ code: 'custom', message: 'invalid_json' });
    }
  }),
  /** Where the line starts in the honeypot's log. Without a usable one the event is still accepted, but cannot be recognized if it is sent again. */
  log_offset: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional().catch(undefined),
});

export type RejectionCode = 'invalid_record' | 'invalid_json' | 'event_too_large';
