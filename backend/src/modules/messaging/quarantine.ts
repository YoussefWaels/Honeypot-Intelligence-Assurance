import { createHash } from 'node:crypto';
import type pg from 'pg';
import { PublicationConflictError } from '../database/repository.js';

export type QuarantineReason = 'invalid_envelope' | 'publication_conflict' | 'unpersistable_envelope';
export interface RejectedMessage {
  content: Buffer;
  messageId: unknown;
  reason: QuarantineReason;
}

// Data PostgreSQL can never store: bad text, encoding, NUL, or out-of-range dates. All other errors are retried.
const PERMANENT_CODES = new Set(['22P02', '22P05', '22021', '22007', '22008']);
export function permanentRejection(error: unknown): QuarantineReason | undefined {
  if (error instanceof PublicationConflictError) return 'publication_conflict';
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && PERMANENT_CODES.has(code) ? 'unpersistable_envelope' : undefined;
}

/** Identifiers are unverified hints for the operator; only the stored bytes are exact. */
function identifier(value: unknown): string | null {
  return typeof value === 'string' && value ? value.replaceAll('\0', '\ufffd').slice(0, 255) : null;
}

export class QuarantineRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}
  /** One autocommitted insert. The delivery hash makes redelivery of the same message a no-op. */
  async quarantine(message: RejectedMessage): Promise<void> {
    let fields: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(message.content.toString('utf8'));
      if (parsed && typeof parsed === 'object') fields = parsed as Record<string, unknown>;
    } catch {
      /* Not JSON: the bytes are still preserved. */
    }
    const hash = createHash('sha256')
      .update(JSON.stringify(message.messageId ?? null))
      .update('\n')
      .update(message.content)
      .digest();
    await this.db.query(
      `INSERT INTO hia.quarantined_messages
      (delivery_sha256, reason, message_id, event_id, source_id, source_type, content)
      VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
      [
        hash,
        message.reason,
        identifier(message.messageId),
        identifier(fields.eventId),
        identifier(fields.sourceId),
        identifier(fields.sourceType),
        message.content,
      ],
    );
  }
  async count(): Promise<number> {
    return Number((await this.db.query('SELECT count(*) AS n FROM hia.quarantined_messages')).rows[0].n);
  }
}
