import type pg from 'pg';

export interface RawEnvelope {
  version: number;
  eventId: string;
  sourceId: string;
  sourceType: string;
  receivedAt: string;
  rawEvent: string;
}
export class PublicationConflictError extends Error {
  constructor() { super('Publication UUID conflicts with a different event'); }
}
export interface StoredEvent extends RawEnvelope { insertedAt: Date }

export class RawEventRepository {
  constructor(private readonly pool: pg.Pool) {}
  async insert(event: RawEnvelope): Promise<'inserted' | 'duplicate'> {
    const result = await this.pool.query(`INSERT INTO hia.raw_events
      (publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
      VALUES ($1, $2, $3, $4, $5, $6::jsonb) ON CONFLICT (publication_id) DO NOTHING RETURNING publication_id`,
    [event.eventId, event.sourceId, event.sourceType, event.receivedAt, event.version, JSON.stringify(event.rawEvent)]);
    if (result.rowCount) return 'inserted';
    const match = await this.pool.query(`SELECT 1 FROM hia.raw_events WHERE publication_id = $1 AND source_id = $2
      AND honeypot_type = $3 AND received_at = $4::timestamptz AND envelope_version = $5 AND raw_event = $6::jsonb`,
    [event.eventId, event.sourceId, event.sourceType, event.receivedAt, event.version, JSON.stringify(event.rawEvent)]);
    if (!match.rowCount) throw new PublicationConflictError();
    return 'duplicate';
  }
  async findByPublicationId(id: string): Promise<StoredEvent | null> {
    const result = await this.pool.query(`SELECT publication_id AS "eventId", source_id AS "sourceId", honeypot_type AS "sourceType",
      received_at AS "receivedAt", envelope_version AS version, raw_event AS "rawEvent", inserted_at AS "insertedAt"
      FROM hia.raw_events WHERE publication_id = $1`, [id]);
    if (!result.rowCount) return null;
    const row = result.rows[0];
    return { ...row, receivedAt: (row.receivedAt as Date).toISOString() } as StoredEvent;
  }
}
