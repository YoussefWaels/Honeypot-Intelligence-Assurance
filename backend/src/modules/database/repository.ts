import { createHash } from 'node:crypto';
import type pg from 'pg';

export interface RawEnvelope {
  version: number;
  eventId: string;
  sourceId: string;
  sourceType: string;
  receivedAt: string;
  rawEvent: string;
  /** Where the line starts in the honeypot's log. Missing for events from before migration 13. */
  logOffset?: number;
}
/**
 * Identifies one line of a honeypot's log. Two equal events are different lines, so both are kept. A rotated log starts again at 0,
 * but its lines differ, because the honeypots write the time in each. Null if the position is unknown: then nothing is treated as a repeat.
 */
export const logKey = ({ logOffset, rawEvent }: Pick<RawEnvelope, 'logOffset' | 'rawEvent'>): string | null =>
  logOffset === undefined ? null : createHash('sha256').update(`${logOffset}\n${rawEvent}`).digest('hex');
export class PublicationConflictError extends Error {
  constructor() {
    super('Publication UUID conflicts with a different event');
  }
}
export interface StoredEvent extends RawEnvelope {
  insertedAt: Date;
}

export class RawEventRepository {
  constructor(private readonly pool: pg.Pool) {}
  /** A duplicate is the same message again, or the same log line in a new message because the collector had to send it again. */
  async insert(event: RawEnvelope): Promise<'inserted' | 'duplicate'> {
    const key = logKey(event);
    const result = await this.pool.query(
      `INSERT INTO hia.raw_events
      (publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event, log_key)
      VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7) ON CONFLICT DO NOTHING RETURNING publication_id`,
      [
        event.eventId,
        event.sourceId,
        event.sourceType,
        event.receivedAt,
        event.version,
        JSON.stringify(event.rawEvent),
        key,
      ],
    );
    if (result.rowCount) return 'inserted';
    const match = await this.pool.query(
      `SELECT 1 FROM hia.raw_events WHERE publication_id = $1 AND source_id = $2
      AND honeypot_type = $3 AND received_at = $4::timestamptz AND envelope_version = $5 AND raw_event = $6::jsonb`,
      [
        event.eventId,
        event.sourceId,
        event.sourceType,
        event.receivedAt,
        event.version,
        JSON.stringify(event.rawEvent),
      ],
    );
    if (match.rowCount) return 'duplicate';
    const line =
      key &&
      (await this.pool.query(
        `SELECT 1 FROM hia.raw_events WHERE source_id = $2 AND log_key = $3
      AND NOT EXISTS (SELECT 1 FROM hia.raw_events WHERE publication_id = $1)`,
        [event.eventId, event.sourceId, key],
      ));
    if (!line || !line.rowCount) throw new PublicationConflictError();
    return 'duplicate';
  }
  async findByPublicationId(id: string): Promise<StoredEvent | null> {
    const result = await this.pool.query(
      `SELECT publication_id AS "eventId", source_id AS "sourceId", honeypot_type AS "sourceType",
      received_at AS "receivedAt", envelope_version AS version, raw_event AS "rawEvent", inserted_at AS "insertedAt"
      FROM hia.raw_events WHERE publication_id = $1`,
      [id],
    );
    if (!result.rowCount) return null;
    const row = result.rows[0];
    return { ...row, receivedAt: (row.receivedAt as Date).toISOString() } as StoredEvent;
  }
}
