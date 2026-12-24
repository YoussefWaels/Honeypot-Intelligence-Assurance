import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import { z } from 'zod';
import { analysisFilterSchema } from './filters.js';
import {
  conditionOf,
  defaultSettings,
  RULES,
  ruleByKey,
  settingsSchemaFor,
  type Rule,
  type RuleSettings,
} from './rules.js';
import { selectedEventsSql, selectionParameters } from './selection.js';
import { micros, millis } from '../database/sql.js';

export const RULE_KEY = 'repeated_failed_authentication';
export const ruleSettingsSchema = settingsSchemaFor(ruleByKey(RULE_KEY)!);
const evaluationSchema = z
  .strictObject({
    revisionId: z.uuid(),
    filters: analysisFilterSchema,
  })
  .refine(
    ({ filters }) =>
      !!filters.from && !!filters.to && Date.parse(filters.to) - Date.parse(filters.from) <= 31 * 86400_000,
    'Rule evaluation requires a time range no longer than 31 days',
  );
export type EvaluationOptions = z.input<typeof evaluationSchema>;

type QueryClient = Pick<pg.Pool, 'query'>;
interface FailedEvent {
  publicationId: string;
  sourceIp: string;
  instanceId: string;
  honeypotType: string;
  time: string;
  timeMicros: string;
}
export interface DetectionCandidate {
  sourceIp: string;
  instanceId: string;
  honeypotType: string;
  observedFrom: string;
  observedTo: string;
  evidenceIds: string[];
}

/** Rows must be ordered by analysis timestamp and publication UUID. */
export function detectFailedAuthentication(rows: FailedEvent[], settings: RuleSettings): DetectionCandidate[] {
  if (!settings.enabled) return [];
  const streams = new Map<string, FailedEvent[]>();
  for (const row of rows) {
    const key = JSON.stringify([row.instanceId, row.sourceIp]);
    const stream = streams.get(key) ?? [];
    stream.push(row);
    streams.set(key, stream);
  }
  const detections: DetectionCandidate[] = [];
  const width = BigInt(settings.windowSeconds) * 1_000_000n;
  for (const stream of streams.values()) {
    for (let start = 0; start < stream.length;) {
      const first = stream[start]!;
      let end = start + 1;
      while (end < stream.length && BigInt(stream[end]!.timeMicros) - BigInt(first.timeMicros) < width) end++;
      if (end - start >= settings.threshold) {
        const evidence = stream.slice(start, start + settings.threshold);
        detections.push({
          sourceIp: first.sourceIp,
          instanceId: first.instanceId,
          honeypotType: first.honeypotType,
          observedFrom: first.time,
          observedTo: evidence[evidence.length - 1]!.time,
          evidenceIds: evidence.map((event) => event.publicationId),
        });
      }
      start = end;
    }
  }
  return detections;
}

/** Create a new immutable revision; callers explicitly choose the revision to evaluate. */
export async function createRuleRevision(client: QueryClient, input: RuleSettings, key = RULE_KEY): Promise<string> {
  const rule = ruleByKey(key);
  if (!rule) throw new Error('Unknown detection rule');
  const settings = settingsSchemaFor(rule).parse(input);
  const id = randomUUID();
  await client.query(
    `INSERT INTO hia.detection_rule_settings(revision_id, rule_key, enabled, threshold, window_seconds)
    VALUES ($1,$2,$3,$4,$5)`,
    [id, key, settings.enabled, settings.threshold, settings.windowSeconds],
  );
  return id;
}
/** Gives each rule that has no settings yet its defaults, so a rule added to the catalogue works after the next migration run. */
export async function addMissingRules(client: QueryClient): Promise<string[]> {
  const known = new Set(
    (await client.query('SELECT DISTINCT rule_key AS key FROM hia.detection_rule_settings')).rows.map(
      (row: { key: string }) => row.key,
    ),
  );
  const missing = RULES.filter(({ key }) => !known.has(key));
  for (const rule of missing) await createRuleRevision(client, defaultSettings(rule), rule.key);
  return missing.map(({ key }) => key);
}
/** Without captured text. */
export const describeAlert = (
  rule: Rule,
  { threshold, windowSeconds }: Pick<RuleSettings, 'threshold' | 'windowSeconds'>,
): string =>
  rule.key === RULE_KEY
    ? `${threshold} failed authentication events were observed from one source IP on one honeypot within ${windowSeconds} seconds; this pattern may warrant investigation.`
    : `${rule.title}: ${conditionOf(rule, threshold, windowSeconds)}, from one source IP${rule.acrossHoneypots ? '' : ' on one honeypot'}; this pattern may warrant investigation.`;

/** Caller must hold a transaction; alert and evidence writes succeed or fail together. */
export async function evaluateInTransaction(
  client: QueryClient,
  input: EvaluationOptions,
): Promise<{ createdAlertIds: string[]; candidateCount: number }> {
  const { revisionId, filters } = evaluationSchema.parse(input);
  const revision = await client.query(
    `SELECT enabled, threshold, window_seconds AS "windowSeconds"
    FROM hia.detection_rule_settings WHERE revision_id = $1 AND rule_key = $2`,
    [revisionId, RULE_KEY],
  );
  if (!revision.rowCount) throw new Error('Rule revision not found');
  const settings = ruleSettingsSchema.parse(revision.rows[0]);
  if (!settings.enabled) return { createdAlertIds: [], candidateCount: 0 };
  const events = await client.query(
    `WITH selected AS (${selectedEventsSql})
    SELECT raw_event_id::text AS "publicationId", host(source_ip) AS "sourceIp", source_id AS "instanceId",
      honeypot_type AS "honeypotType", ${micros('analysis_time')} AS time,
      (extract(epoch FROM analysis_time) * 1000000)::bigint::text AS "timeMicros"
    FROM selected WHERE source_ip IS NOT NULL AND honeypot_type = 'cowrie'
      AND category = 'authentication' AND original_event_type = 'cowrie.login.failed'
    ORDER BY analysis_time, raw_event_id LIMIT 5001`,
    selectionParameters(filters),
  );
  if (events.rows.length > 5000) throw new Error('Rule selection exceeds 5000 events; narrow the filters');
  const candidates = detectFailedAuthentication(events.rows as FailedEvent[], settings);
  const createdAlertIds: string[] = [];
  for (const candidate of candidates) {
    const id = randomUUID();
    const description = describeAlert(ruleByKey(RULE_KEY)!, settings);
    const inserted = await client.query(
      `INSERT INTO hia.detection_alerts
      (alert_id, rule_revision_id, rule_key, scope, threshold, window_seconds, severity, observed_from, observed_to,
       source_id, honeypot_type, source_ip, evidence_ids, description)
      VALUES ($1,$2,$3,$4,$5,$6,'medium',$7,$8,$9,$10,$11::inet,$12::uuid[],$13)
      ON CONFLICT (rule_key, scope, threshold, window_seconds, evidence_ids) DO NOTHING RETURNING alert_id`,
      [
        id,
        revisionId,
        RULE_KEY,
        filters.scope,
        settings.threshold,
        settings.windowSeconds,
        candidate.observedFrom,
        candidate.observedTo,
        candidate.instanceId,
        candidate.honeypotType,
        candidate.sourceIp,
        candidate.evidenceIds,
        description,
      ],
    );
    if (!inserted.rowCount) continue;
    await client.query(
      `INSERT INTO hia.detection_alert_evidence(alert_id, raw_event_id, position)
      SELECT $1, event_id, ordinal::integer FROM unnest($2::uuid[]) WITH ORDINALITY AS evidence(event_id, ordinal)`,
      [id, candidate.evidenceIds],
    );
    createdAlertIds.push(id);
  }
  return { createdAlertIds, candidateCount: candidates.length };
}

export interface CurrentRule extends RuleSettings {
  key: string;
  revisionId: string;
  createdAt: string;
}
const revision = `rule_key AS key, revision_id::text AS "revisionId", enabled, threshold, window_seconds AS "windowSeconds",
      ${millis('created_at')} AS "createdAt"`;
/** The revision of each rule that automatic analysis uses, in the order of the catalogue. */
export async function currentRules(client: QueryClient): Promise<CurrentRule[]> {
  const { rows } = await client.query(
    `SELECT DISTINCT ON (rule_key) ${revision} FROM hia.detection_rule_settings ORDER BY rule_key, created_at DESC, revision_id DESC`,
  );
  const found = new Map((rows as CurrentRule[]).map((row) => [row.key, row]));
  return RULES.map(({ key }) => {
    const current = found.get(key);
    if (!current) throw new Error('Rule settings unavailable');
    return current;
  });
}
export class DetectionSettingsRepository {
  constructor(private readonly pool: Pick<pg.Pool, 'connect' | 'query'>) {}
  current(): Promise<CurrentRule[]> {
    return currentRules(this.pool);
  }
  /** Newest first, so the first one is in use. */
  async history(key: string, limit: number): Promise<CurrentRule[]> {
    return (
      await this.pool.query(
        `SELECT ${revision} FROM hia.detection_rule_settings WHERE rule_key = $1 ORDER BY created_at DESC, revision_id DESC LIMIT $2`,
        [key, limit],
      )
    ).rows as CurrentRule[];
  }
  /** Adds a revision only if the caller saw the current one; null means someone changed it first. Equal settings add nothing. */
  async update(key: string, baseRevisionId: string, input: RuleSettings): Promise<CurrentRule | null> {
    const settings = settingsSchemaFor(ruleByKey(key)!).parse(input),
      client = await this.pool.connect();
    const current = async (): Promise<CurrentRule> => (await currentRules(client)).find((rule) => rule.key === key)!;
    try {
      await client.query('BEGIN');
      await client.query("SELECT pg_advisory_xact_lock(hashtext('hia_detection_settings'))");
      const before = await current();
      let result: CurrentRule | null = null;
      if (before.revisionId === baseRevisionId) {
        const same =
          before.enabled === settings.enabled &&
          before.threshold === settings.threshold &&
          before.windowSeconds === settings.windowSeconds;
        if (!same) await createRuleRevision(client, settings, key);
        result = same ? before : await current();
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

export class DetectionRepository {
  constructor(private readonly pool: Pick<pg.Pool, 'connect'>) {}
  async evaluate(input: EvaluationOptions): Promise<{ createdAlertIds: string[]; candidateCount: number }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await evaluateInTransaction(client, input);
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
