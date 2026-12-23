import type pg from 'pg';
import { RawEventRepository, type RawEnvelope } from '../database/repository.js';
import { QuarantineRepository, type RejectedMessage } from '../messaging/quarantine.js';
import { CowrieAdapter } from './cowrie.js';
import { OpenCanaryAdapter } from './opencanary.js';
import type { NormalizationOutcome } from './adapter.js';

const cowrie = new CowrieAdapter();
const opencanary = new OpenCanaryAdapter();
function normalize(raw: RawEnvelope): NormalizationOutcome {
  if (raw.sourceType === 'cowrie') return cowrie.normalize(raw);
  if (raw.sourceType === 'opencanary') return opencanary.normalize(raw);
  return { status: 'unsupported', reason: 'unsupported_source' };
}

/** Serializes processing per publication across deliveries and backfill, without UPDATE privileges. */
export class NormalizingEventStore {
  constructor(private readonly pool: pg.Pool) {}
  quarantine(message: RejectedMessage): Promise<void> {
    return new QuarantineRepository(this.pool).quarantine(message);
  }
  async insert(raw: RawEnvelope): Promise<'inserted' | 'duplicate'> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))', [raw.eventId]);
      const repository = new RawEventRepository(client as unknown as pg.Pool);
      const result = await repository.insert(raw);
      const existing = await client.query(
        `SELECT 1 FROM hia.normalized_events WHERE raw_event_id = $1
        UNION ALL SELECT 1 FROM hia.normalization_failures WHERE raw_event_id = $1
        UNION ALL SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM hia.raw_events WHERE publication_id = $1)`,
        [raw.eventId],
      );
      // Nothing is stored under this ID if it repeats a log line that was already stored under another one.
      if (!existing.rowCount) {
        const outcome = normalize(raw);
        if (outcome.status === 'normalized') {
          const e = outcome.event;
          await client.query('SAVEPOINT normalized_insert');
          try {
            await client.query(
              `INSERT INTO hia.normalized_events (raw_event_id, original_event_type, category,
              occurred_at, original_timestamp, source_ip, source_port, destination_ip, destination_port,
              protocol, session_id, message, attributes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)`,
              [
                e.rawEventId,
                e.originalEventType,
                e.category,
                e.occurredAt,
                e.originalTimestamp,
                e.sourceIp,
                e.sourcePort,
                e.destinationIp,
                e.destinationPort,
                e.protocol,
                e.sessionId,
                e.message,
                JSON.stringify(e.attributes),
              ],
            );
          } catch (error) {
            // PostgreSQL rejects some valid JSON strings (for example U+0000) and other invalid data values.
            const code = (error as { code?: string }).code;
            if (!code?.startsWith('22') && code !== '23514') throw error;
            await client.query('ROLLBACK TO SAVEPOINT normalized_insert');
            await client.query(
              `INSERT INTO hia.normalization_failures (raw_event_id, outcome, reason)
              VALUES ($1, 'malformed', 'unpersistable_normalized_event')`,
              [raw.eventId],
            );
          }
        } else {
          await client.query(
            'INSERT INTO hia.normalization_failures (raw_event_id, outcome, reason) VALUES ($1, $2, $3)',
            [raw.eventId, outcome.status, outcome.reason],
          );
        }
      }
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  /** One operator-invoked batch; callers can repeat until it returns zero. */
  async backfill(limit: number, sourceId?: string): Promise<number> {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('Invalid batch size');
    const rows = await this.pool.query(
      `SELECT r.publication_id AS "eventId", r.source_id AS "sourceId",
      r.honeypot_type AS "sourceType", r.received_at AS "receivedAt", r.envelope_version AS version, r.raw_event AS "rawEvent"
      FROM hia.raw_events r WHERE ($2::text IS NULL OR r.source_id = $2)
      AND NOT EXISTS (SELECT 1 FROM hia.normalized_events n WHERE n.raw_event_id = r.publication_id)
      AND NOT EXISTS (SELECT 1 FROM hia.normalization_failures f WHERE f.raw_event_id = r.publication_id)
      ORDER BY r.inserted_at, r.publication_id LIMIT $1`,
      [limit, sourceId ?? null],
    );
    for (const row of rows.rows)
      await this.insert({ ...row, receivedAt: (row.receivedAt as Date).toISOString() } as RawEnvelope);
    return rows.rows.length;
  }
}
