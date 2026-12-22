import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import { ruleSettingsSchema, RULE_KEY } from './detection.js';
import { selectedEventsSql, selectionParameters } from './selection.js';

/** A source clock further ahead than this is not trusted; receipt time is used so it cannot silence its stream. */
export const MAX_FUTURE_SKEW_SECONDS = 300;

type Client = Pick<pg.PoolClient, 'query'>;

/** Caller owns the transaction. The global lock preserves per-stream processing order across workers. */
export async function processOneInTransaction(client: Client): Promise<boolean> {
  const lock = await client.query("SELECT pg_try_advisory_xact_lock(hashtext('hia_automatic_analysis')) AS locked");
  if (!lock.rows[0].locked) return false;
  const next = await client.query(`SELECT raw_event_id::text AS id FROM hia.normalized_events
    WHERE analysis_pending = true ORDER BY analysis_queued_at, raw_event_id LIMIT 1 FOR UPDATE SKIP LOCKED`);
  if (!next.rowCount) return false;
  const id = next.rows[0].id as string;
  const config = await client.query("SELECT activated_at, scope FROM hia.analysis_configuration WHERE name='automatic'");
  if (!config.rowCount || config.rows[0].scope !== 'exclude-known-test') throw new Error('Analysis configuration unavailable');
  const revisions = await client.query(`SELECT revision_id::text AS id, enabled, threshold, window_seconds AS "windowSeconds"
    FROM hia.detection_rule_settings WHERE rule_key=$1 ORDER BY created_at DESC, revision_id DESC LIMIT 1`, [RULE_KEY]);
  if (!revisions.rowCount) throw new Error('Analysis rule unavailable');
  const revision = revisions.rows[0];
  const settings = ruleSettingsSchema.parse({ enabled: revision.enabled, threshold: revision.threshold, windowSeconds: revision.windowSeconds });
  if (settings.enabled) {
    const selection = await client.query(`WITH eligible AS (${selectedEventsSql}), selected AS (
        SELECT e.raw_event_id, e.source_id, e.source_ip, e.honeypot_type, e.category, e.original_event_type, r.received_at,
          CASE WHEN e.analysis_time > r.received_at + ($13::integer * interval '1 second') THEN r.received_at ELSE e.analysis_time END AS analysis_time
        FROM eligible e JOIN hia.raw_events r ON r.publication_id = e.raw_event_id WHERE e.raw_event_id=$12)
      SELECT raw_event_id::text AS id, source_id AS "sourceId", host(source_ip) AS ip,
        to_char(analysis_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS time,
        (extract(epoch FROM analysis_time)*1000000)::bigint::text AS micros
      FROM selected WHERE source_ip IS NOT NULL AND honeypot_type='cowrie'
        AND category='authentication' AND original_event_type='cowrie.login.failed'
        AND received_at >= (SELECT activated_at FROM hia.analysis_configuration WHERE name='automatic')`,
    [...selectionParameters({ scope: 'exclude-known-test' }), id, MAX_FUTURE_SKEW_SECONDS]);
    if (selection.rowCount) {
      const e = selection.rows[0];
      const state = await client.query(`SELECT alert_active AS active,
        (extract(epoch FROM last_seen)*1000000)::bigint::text AS micros
        FROM hia.analysis_streams WHERE rule_revision_id=$1 AND source_id=$2 AND source_ip=$3::inet`, [revision.id, e.sourceId, e.ip]);
      const old = state.rows[0];
      const now = BigInt(e.micros);
      const previous = old ? BigInt(old.micros) : now;
      const late = now < previous;
      let active = !!old?.active && (late || now - previous < BigInt(settings.windowSeconds) * 1000000n);
      await client.query(`INSERT INTO hia.analysis_events(raw_event_id,rule_revision_id,source_id,source_ip,analysis_time)
        VALUES ($1,$2,$3,$4::inet,$5)`, [id, revision.id, e.sourceId, e.ip, e.time]);
      if (!late && !active) {
        const evidence = await client.query(`SELECT raw_event_id::text AS id,
          to_char(analysis_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS time
          FROM hia.analysis_events WHERE rule_revision_id=$1 AND source_id=$2 AND source_ip=$3::inet
            AND analysis_time > $4::timestamptz - ($5::integer * interval '1 second') AND analysis_time <= $4::timestamptz
          ORDER BY analysis_time DESC, raw_event_id DESC LIMIT $6`,
        [revision.id, e.sourceId, e.ip, e.time, settings.windowSeconds, settings.threshold]);
        if (evidence.rows.length >= settings.threshold) {
          const ordered = evidence.rows.reverse();
          const ids = ordered.map((row: { id: string }) => row.id);
          const alert = randomUUID();
          const description = `${settings.threshold} failed authentication events were observed from one source IP on one honeypot within ${settings.windowSeconds} seconds; this pattern may warrant investigation.`;
          const inserted = await client.query(`INSERT INTO hia.detection_alerts
            (alert_id,rule_revision_id,rule_key,scope,threshold,window_seconds,severity,observed_from,observed_to,source_id,honeypot_type,source_ip,evidence_ids,description)
            VALUES ($1,$2,$3,'exclude-known-test',$4,$5,'medium',$6,$7,$8,'cowrie',$9::inet,$10::uuid[],$11)
            ON CONFLICT (rule_key,scope,threshold,window_seconds,evidence_ids) DO NOTHING RETURNING alert_id`,
          [alert, revision.id, RULE_KEY, settings.threshold, settings.windowSeconds, ordered[0].time,
            ordered[ordered.length - 1].time, e.sourceId, e.ip, ids, description]);
          if (inserted.rowCount) await client.query(`INSERT INTO hia.detection_alert_evidence(alert_id,raw_event_id,position)
            SELECT $1,event_id,ordinal::integer FROM unnest($2::uuid[]) WITH ORDINALITY AS e(event_id,ordinal)`, [alert, ids]);
          active = true;
        }
      }
      await client.query(`INSERT INTO hia.analysis_streams(rule_revision_id,source_id,source_ip,last_seen,alert_active)
        VALUES ($1,$2,$3::inet,$4,$5) ON CONFLICT (rule_revision_id,source_id,source_ip)
        DO UPDATE SET last_seen=GREATEST(hia.analysis_streams.last_seen,EXCLUDED.last_seen),alert_active=EXCLUDED.alert_active`,
      [revision.id, e.sourceId, e.ip, e.time, active]);
    }
  }
  await client.query('UPDATE hia.normalized_events SET analysis_pending=false WHERE raw_event_id=$1', [id]);
  return true;
}

export class AnalysisStore {
  constructor(private readonly pool: Pick<pg.Pool, 'connect'>) {}
  async processOne(): Promise<boolean> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const processed = await processOneInTransaction(client);
      await client.query('COMMIT');
      return processed;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally { client.release(); }
  }
}

export interface AnalysisLog { info(message: string): void; warn(message: string): void }
export class AnalysisProcessor {
  private stopped = true;
  private timer?: NodeJS.Timeout;
  private active?: Promise<void>;
  private status: 'stopped' | 'starting' | 'ready' | 'backoff' = 'stopped';
  private failures = 0;
  constructor(private readonly store: Pick<AnalysisStore, 'processOne'>, private readonly log: AnalysisLog) {}
  getStatus() { return this.status; }
  start(): void { if (!this.stopped) return; this.stopped = false; this.status = 'starting'; this.run(); }
  private run(): void {
    if (this.stopped) return;
    this.active = this.batch().finally(() => { this.active = undefined; });
  }
  private async batch(): Promise<void> {
    try {
      let count = 0;
      while (!this.stopped && count < 25 && await this.store.processOne()) count++;
      if (this.stopped) return;
      if (this.status !== 'ready') this.log.info('Automatic analysis ready');
      this.status = 'ready'; this.failures = 0;
      this.schedule(count === 25 ? 100 : 5000);
    } catch {
      if (this.stopped) return;
      if (this.status !== 'backoff') this.log.warn('Automatic analysis unavailable; retrying');
      this.status = 'backoff'; this.failures++;
      this.schedule(Math.min(30000, 5000 * 2 ** Math.min(this.failures - 1, 3)));
    }
  }
  private schedule(delay: number): void {
    this.timer = setTimeout(() => { this.timer = undefined; this.run(); }, delay);
    this.timer.unref();
  }
  async close(): Promise<void> { this.stopped = true; this.status = 'stopped'; if (this.timer) clearTimeout(this.timer); await this.active; }
}
