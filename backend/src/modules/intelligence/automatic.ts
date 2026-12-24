import { createHash, randomUUID } from 'node:crypto';
import type pg from 'pg';
import { currentRules, describeAlert, type CurrentRule } from './detection.js';
import { RULES, settingsSchemaFor, type Rule, type RuleMatch } from './rules.js';
import { selectedEventsSql, selectionParameters } from './selection.js';
import { micros } from '../database/sql.js';

/** A source clock further ahead than this is not trusted; receipt time is used so it cannot silence its stream. */
export const MAX_FUTURE_SKEW_SECONDS = 300;
/** A rule that counts different values looks at this many of its latest events at most, which bounds the work during a flood. */
const MAX_COMPARED = 2000;
/** Stands for all honeypots in the state of a rule that counts them together. A honeypot cannot have this ID. */
const ALL_HONEYPOTS = '*';
/** Whether an event has to come first in a sequence, or can raise the alert itself. */
const PRIOR = 1,
  TRIGGER = 2;

type Client = Pick<pg.PoolClient, 'query'>;
interface AnalysedEvent {
  id: string;
  sourceId: string;
  honeypotType: string;
  ip: string;
  type: string | null;
  attributes: Record<string, unknown>;
  time: string;
  micros: string;
}
interface Evidence {
  id: string;
  time: string;
}

/** Caller owns the transaction. The global lock preserves per-stream processing order across workers. */
export async function processOneInTransaction(client: Client): Promise<boolean> {
  const lock = await client.query("SELECT pg_try_advisory_xact_lock(hashtext('hia_automatic_analysis')) AS locked");
  if (!lock.rows[0].locked) return false;
  const next = await client.query(`SELECT raw_event_id::text AS id FROM hia.normalized_events
    WHERE analysis_pending = true ORDER BY analysis_queued_at, raw_event_id LIMIT 1 FOR UPDATE SKIP LOCKED`);
  if (!next.rowCount) return false;
  const id = next.rows[0].id as string;
  const config = await client.query(
    "SELECT activated_at, scope FROM hia.analysis_configuration WHERE name='automatic'",
  );
  if (!config.rowCount || config.rows[0].scope !== 'exclude-known-test')
    throw new Error('Analysis configuration unavailable');
  const settings = new Map((await currentRules(client)).map((rule) => [rule.key, rule]));
  const selection = await client.query(
    `WITH eligible AS (${selectedEventsSql})
      SELECT e.raw_event_id::text AS id, e.source_id AS "sourceId", e.honeypot_type AS "honeypotType", host(e.source_ip) AS ip, e.original_event_type AS type, n.attributes,
        ${micros('t.at')} AS time, (extract(epoch FROM t.at)*1000000)::bigint::text AS micros
      FROM eligible e JOIN hia.raw_events r ON r.publication_id = e.raw_event_id JOIN hia.normalized_events n ON n.raw_event_id = e.raw_event_id
        CROSS JOIN LATERAL (SELECT CASE WHEN e.analysis_time > r.received_at + ($13::integer * interval '1 second') THEN r.received_at ELSE e.analysis_time END AS at) t
      WHERE e.raw_event_id = $12 AND e.source_ip IS NOT NULL
        AND r.received_at >= (SELECT activated_at FROM hia.analysis_configuration WHERE name='automatic')`,
    [...selectionParameters({ scope: 'exclude-known-test' }), id, MAX_FUTURE_SKEW_SECONDS],
  );
  const event = selection.rows[0] as AnalysedEvent | undefined;
  if (event)
    for (const rule of RULES) {
      const current = settings.get(rule.key)!;
      if (!current.enabled) continue;
      const match = rule.match(event);
      if (match) await applyRule(client, rule, current, event, match);
    }
  await client.query('UPDATE hia.normalized_events SET analysis_pending=false WHERE raw_event_id=$1', [id]);
  return true;
}

/**
 * Records that the event counts for the rule, and raises an alert if the rule is now met. While its alert is active, later events belong to it,
 * until none comes for a full window. An event older than the latest one is kept as evidence but raises nothing.
 */
async function applyRule(
  client: Client,
  rule: Rule,
  current: CurrentRule,
  event: AnalysedEvent,
  match: RuleMatch,
): Promise<void> {
  const { threshold, windowSeconds } = settingsSchemaFor(rule).parse({
    enabled: current.enabled,
    threshold: current.threshold,
    windowSeconds: current.windowSeconds,
  });
  const source = rule.acrossHoneypots ? ALL_HONEYPOTS : event.sourceId,
    stream = [current.revisionId, source, event.ip];
  // Only a digest, so a captured password is not stored a second time.
  const value = match.value === undefined ? null : createHash('sha256').update(match.value).digest();
  await client.query(
    `INSERT INTO hia.analysis_events(rule_revision_id,source_id,source_ip,raw_event_id,analysis_time,step,value_sha256)
    VALUES ($1,$2,$3::inet,$4,$5,$6,$7)`,
    [...stream, event.id, event.time, match.prior ? PRIOR : TRIGGER, value],
  );
  if (match.prior) return;
  const old = (
    await client.query(
      `SELECT alert_active AS active, (extract(epoch FROM last_seen)*1000000)::bigint::text AS micros
    FROM hia.analysis_streams WHERE rule_revision_id=$1 AND source_id=$2 AND source_ip=$3::inet`,
      stream,
    )
  ).rows[0] as { active: boolean; micros: string } | undefined;
  const now = BigInt(event.micros),
    previous = old ? BigInt(old.micros) : now,
    late = now < previous;
  let active = !!old?.active && (late || now - previous < BigInt(windowSeconds) * 1000000n);
  if (!late && !active) {
    const evidence = await findEvidence(client, rule, stream, event, threshold, windowSeconds);
    if (evidence) {
      const ids = evidence.map((item) => item.id),
        alert = randomUUID();
      const inserted = await client.query(
        `INSERT INTO hia.detection_alerts
        (alert_id,rule_revision_id,rule_key,scope,threshold,window_seconds,severity,observed_from,observed_to,source_id,honeypot_type,source_ip,evidence_ids,description)
        VALUES ($1,$2,$3,'exclude-known-test',$4,$5,$6,$7,$8,$9,$10,$11::inet,$12::uuid[],$13)
        ON CONFLICT (rule_key,scope,threshold,window_seconds,evidence_ids) DO NOTHING RETURNING alert_id`,
        [
          alert,
          current.revisionId,
          rule.key,
          threshold,
          windowSeconds,
          rule.severity,
          evidence[0]!.time,
          evidence.at(-1)!.time,
          event.sourceId,
          event.honeypotType,
          event.ip,
          ids,
          describeAlert(rule, { threshold, windowSeconds }),
        ],
      );
      if (inserted.rowCount)
        await client.query(
          `INSERT INTO hia.detection_alert_evidence(alert_id,raw_event_id,position)
        SELECT $1,event_id,ordinal::integer FROM unnest($2::uuid[]) WITH ORDINALITY AS e(event_id,ordinal)`,
          [alert, ids],
        );
      active = true;
    }
  }
  await client.query(
    `INSERT INTO hia.analysis_streams(rule_revision_id,source_id,source_ip,last_seen,alert_active)
    VALUES ($1,$2,$3::inet,$4,$5) ON CONFLICT (rule_revision_id,source_id,source_ip)
    DO UPDATE SET last_seen=GREATEST(hia.analysis_streams.last_seen,EXCLUDED.last_seen),alert_active=EXCLUDED.alert_active`,
    [...stream, event.time, active],
  );
}

/** The latest events that meet the rule, oldest first, or null. The analysed event is always the last one. */
async function findEvidence(
  client: Client,
  rule: Rule,
  stream: string[],
  event: AnalysedEvent,
  threshold: number,
  windowSeconds: number,
): Promise<Evidence[] | null> {
  if (threshold === 1 && rule.kind === 'count') return [event];
  const inWindow = `FROM hia.analysis_events WHERE rule_revision_id=$1 AND source_id=$2 AND source_ip=$3::inet AND step=$7
      AND analysis_time > $4::timestamptz - ($5::integer * interval '1 second') AND analysis_time <= $4::timestamptz`;
  const latest =
    rule.kind === 'distinct'
      ? `SELECT DISTINCT ON (value_sha256) raw_event_id, analysis_time FROM (SELECT raw_event_id, analysis_time, value_sha256 ${inWindow}
      ORDER BY analysis_time DESC, raw_event_id DESC LIMIT ${MAX_COMPARED}) recent ORDER BY value_sha256, analysis_time DESC, raw_event_id DESC`
      : `SELECT raw_event_id, analysis_time ${inWindow}`;
  const { rows } = await client.query(
    `SELECT raw_event_id::text AS id, ${micros('analysis_time')} AS time
    FROM (${latest}) e ORDER BY analysis_time DESC, raw_event_id DESC LIMIT $6`,
    [...stream, event.time, windowSeconds, threshold, rule.kind === 'sequence' ? PRIOR : TRIGGER],
  );
  if (rows.length < threshold) return null;
  const evidence = (rows as Evidence[]).reverse();
  return rule.kind === 'sequence' ? [...evidence, event] : evidence;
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
    } finally {
      client.release();
    }
  }
}

export interface AnalysisLog {
  info(message: string): void;
  warn(message: string): void;
}
export class AnalysisProcessor {
  private stopped = true;
  private timer?: NodeJS.Timeout;
  private active?: Promise<void>;
  private status: 'stopped' | 'starting' | 'ready' | 'backoff' = 'stopped';
  private failures = 0;
  constructor(
    private readonly store: Pick<AnalysisStore, 'processOne'>,
    private readonly log: AnalysisLog,
  ) {}
  getStatus() {
    return this.status;
  }
  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.status = 'starting';
    this.run();
  }
  private run(): void {
    if (this.stopped) return;
    this.active = this.batch().finally(() => {
      this.active = undefined;
    });
  }
  private async batch(): Promise<void> {
    try {
      let count = 0;
      while (!this.stopped && count < 25 && (await this.store.processOne())) count++;
      if (this.stopped) return;
      if (this.status !== 'ready') this.log.info('Automatic analysis ready');
      this.status = 'ready';
      this.failures = 0;
      this.schedule(count === 25 ? 100 : 5000);
    } catch {
      if (this.stopped) return;
      if (this.status !== 'backoff') this.log.warn('Automatic analysis unavailable; retrying');
      this.status = 'backoff';
      this.failures++;
      this.schedule(Math.min(30000, 5000 * 2 ** Math.min(this.failures - 1, 3)));
    }
  }
  private schedule(delay: number): void {
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.run();
    }, delay);
    this.timer.unref();
  }
  async close(): Promise<void> {
    this.stopped = true;
    this.status = 'stopped';
    if (this.timer) clearTimeout(this.timer);
    await this.active;
  }
}
