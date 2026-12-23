import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import { millis } from '../database/sql.js';

/** Null keeps events forever. */
export const KEEP_DAYS = [30, 90, 180, 365] as const;
export type KeepDays = (typeof KEEP_DAYS)[number] | null;
export interface RetentionSetting {
  revisionId: string;
  keepDays: KeepDays;
  createdAt: string;
}
export interface RetentionPreview {
  /** Stored events, and how many of them are kept whatever their age, because they support an alert. */
  stored: number;
  protected: number;
  /** How many events each setting would delete now. */
  options: Array<{ keepDays: number; events: number }>;
}
export interface RetentionRun {
  keepDays: number;
  startedAt: string;
  finishedAt: string;
  deleted: number;
}

/** The settings side, for the website. It can count and choose, but the database lets only the worker delete. */
export class RetentionRepository {
  constructor(private readonly pool: Pick<pg.Pool, 'connect' | 'query'>) {}
  private async read(db: Pick<pg.Pool, 'query'>): Promise<RetentionSetting> {
    return (
      await db.query(
        `SELECT revision_id::text AS "revisionId", keep_days AS "keepDays", ${millis('created_at')} AS "createdAt" FROM hia.retention_settings ORDER BY created_at DESC, revision_id DESC LIMIT 1`,
      )
    ).rows[0] as RetentionSetting;
  }
  current(): Promise<RetentionSetting> {
    return this.read(this.pool);
  }
  /** Uses the same conditions as the database function hia.delete_old_events. */
  async preview(): Promise<RetentionPreview> {
    const { rows } = await this.pool
      .query(`SELECT count(*)::int AS stored, (count(*) FILTER (WHERE evidence))::int AS protected,
        ${KEEP_DAYS.map((days) => `(count(*) FILTER (WHERE NOT evidence AND NOT waiting AND received_at < clock_timestamp() - make_interval(days => ${days})))::int AS "${days}"`).join(', ')}
      FROM (SELECT r.received_at, EXISTS (SELECT 1 FROM hia.detection_alert_evidence e WHERE e.raw_event_id = r.publication_id) AS evidence, COALESCE(n.analysis_pending, false) AS waiting
        FROM hia.raw_events r LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id) x`);
    const counts = rows[0] as Record<string, number>;
    return {
      stored: counts.stored!,
      protected: counts.protected!,
      options: KEEP_DAYS.map((keepDays) => ({ keepDays, events: counts[keepDays]! })),
    };
  }
  async lastRun(): Promise<RetentionRun | null> {
    return (
      ((
        await this.pool
          .query(`SELECT keep_days AS "keepDays", ${millis('started_at')} AS "startedAt", ${millis('finished_at')} AS "finishedAt", deleted_count AS deleted
      FROM hia.retention_runs WHERE finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT 1`)
      ).rows[0] as RetentionRun | undefined) ?? null
    );
  }
  /** Adds a revision only if the caller saw the current one; null means someone changed it first. */
  async update(baseRevisionId: string, keepDays: KeepDays): Promise<RetentionSetting | null> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT pg_advisory_xact_lock(hashtext('hia_retention_settings'))");
      const before = await this.read(client);
      let result: RetentionSetting | null = null;
      if (before.revisionId === baseRevisionId) {
        if (before.keepDays !== keepDays)
          await client.query('INSERT INTO hia.retention_settings (revision_id, keep_days) VALUES ($1, $2)', [
            randomUUID(),
            keepDays,
          ]);
        result = await this.read(client);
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
}
