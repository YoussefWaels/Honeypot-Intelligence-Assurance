import { randomUUID } from 'node:crypto';
import type pg from 'pg';

const CHECK_MS = 60_000,
  PAUSE_MS = 100,
  BATCH = 500;

/** The worker's side. The database function reads the setting itself, so the worker cannot choose which events go. */
export class RetentionStore {
  constructor(private readonly pool: Pick<pg.Pool, 'query'>) {}
  /** Starts a run if events are not kept forever and the current setting has not been applied for a day; otherwise null. */
  async begin(): Promise<string | null> {
    const { rows } = await this.pool.query(
      `INSERT INTO hia.retention_runs (run_id, revision_id, keep_days)
      SELECT $1, s.revision_id, s.keep_days FROM (SELECT revision_id, keep_days FROM hia.retention_settings ORDER BY created_at DESC, revision_id DESC LIMIT 1) s
      WHERE s.keep_days IS NOT NULL AND NOT EXISTS (SELECT 1 FROM hia.retention_runs r WHERE r.revision_id = s.revision_id AND r.finished_at IS NOT NULL AND r.started_at > clock_timestamp() - interval '1 day')
      RETURNING run_id::text AS id`,
      [randomUUID()],
    );
    return (rows[0]?.id as string | undefined) ?? null;
  }
  /** Deletes and counts in one statement, so the recorded number is right even if the worker stops. Zero ends the run. */
  async deleteBatch(runId: string): Promise<number> {
    const { rows } = await this.pool.query(
      `WITH deleted AS MATERIALIZED (SELECT hia.delete_old_events($2) AS n)
      UPDATE hia.retention_runs SET deleted_count = deleted_count + deleted.n, finished_at = CASE WHEN deleted.n = 0 THEN clock_timestamp() END FROM deleted WHERE run_id = $1 RETURNING deleted.n`,
      [runId, BATCH],
    );
    return rows[0].n as number;
  }
}

export class RetentionProcessor {
  private stopped = true;
  private failing = false;
  private timer?: NodeJS.Timeout;
  private wake?: () => void;
  private active?: Promise<void>;
  constructor(
    private readonly store: Pick<RetentionStore, 'begin' | 'deleteBatch'>,
    private readonly log: { info(message: string): void; warn(message: string): void },
  ) {}
  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.active = this.loop();
  }
  private async loop(): Promise<void> {
    while (!this.stopped) {
      try {
        const run = await this.store.begin();
        if (run) await this.clear(run);
        this.failing = false;
      } catch {
        if (!this.failing && !this.stopped) this.log.warn('Automatic deletion unavailable; retrying');
        this.failing = true;
      }
      await this.pause(CHECK_MS);
    }
  }
  private async clear(run: string): Promise<void> {
    let deleted = 0;
    while (!this.stopped) {
      const batch = await this.store.deleteBatch(run);
      if (!batch) {
        this.log.info(`Automatic deletion finished: ${deleted} old events deleted`);
        return;
      }
      deleted += batch;
      // Leaves the database to event storage in between.
      await this.pause(PAUSE_MS);
    }
  }
  private pause(milliseconds: number): Promise<void> {
    if (this.stopped) return Promise.resolve();
    return new Promise((resolve) => {
      this.wake = resolve;
      this.timer = setTimeout(resolve, milliseconds);
      this.timer.unref();
    });
  }
  async close(): Promise<void> {
    this.stopped = true;
    clearTimeout(this.timer);
    this.wake?.();
    await this.active;
  }
}
