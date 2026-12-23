import type pg from 'pg';
import { RULES, ruleByKey, type Rule } from './rules.js';
import { micros } from '../database/sql.js';
import { toPage, type EventRepository, type EventSummary, type Page, type Position } from './events.js';
import { knownTestParameters, knownTestSql } from './selection.js';

export const SEVERITIES = ['low', 'medium', 'high'] as const;
/** Rules whose alerts count every later failed login too. For the others, only the evidence is counted. */
const LOGIN_RULES = RULES.filter(({ kind, unit }) => kind === 'count' && unit === 'failed login').map(({ key }) => key);

type RuleText = Pick<Rule, 'title' | 'category' | 'kind' | 'unit' | 'units'>;
export interface AlertSummary {
  alertId: string;
  severity: string;
  detectedAt: string;
  observedFrom: string;
  observedTo: string;
  instanceId: string;
  honeypotType: string;
  sourceIp: string;
  description: string;
  includesTestActivity: boolean;
  rule: { key: string; revisionId: string; threshold: number; windowSeconds: number } & RuleText;
}
/** The events of an alert. For failed logins, from its first event until none arrived for a full time window. Otherwise its evidence, so there can be more. */
export interface Burst {
  count: number;
  countIsMinimum: boolean;
  lastAt: string;
  /** Milliseconds after the first one, at most MAX_MARKS. */ offsetsMs: number[];
}
/** Without any counted event, because they were labelled as test activity after the alert was raised, only the threshold is known. */
export const burstOf = (
  alert: Pick<AlertSummary, 'alertId' | 'observedTo' | 'rule'>,
  bursts: Readonly<Record<string, Burst>>,
): Burst =>
  bursts[alert.alertId] ?? {
    count: alert.rule.threshold,
    countIsMinimum: true,
    lastAt: alert.observedTo,
    offsetsMs: [],
  };
export interface AlertDetails extends Omit<AlertSummary, 'rule'> {
  rule: AlertSummary['rule'] & Pick<Rule, 'explanation' | 'meaning'>;
  evidence: EventSummary[];
}
export interface AlertFilter {
  includeTestActivity: boolean;
  from?: string;
  to?: string;
  sourceIps?: string[];
  instanceIds?: string[];
  severities?: string[];
  ruleKeys?: string[];
}

const columns = `alert_id::text AS "alertId", severity, ${micros('detected_at')} AS "detectedAt", ${micros('observed_from')} AS "observedFrom", ${micros('observed_to')} AS "observedTo",
  source_id AS "instanceId", honeypot_type AS "honeypotType", host(source_ip) AS "sourceIp", description, scope = 'all' AS "includesTestActivity",
  jsonb_build_object('key', rule_key, 'revisionId', rule_revision_id, 'threshold', threshold, 'windowSeconds', window_seconds) AS rule`;
const selected = `($1::boolean OR scope = 'exclude-known-test') AND ($2::timestamptz IS NULL OR detected_at >= $2) AND ($3::timestamptz IS NULL OR detected_at < $3)
  AND ($4::inet[] IS NULL OR source_ip = ANY($4::inet[])) AND ($5::text[] IS NULL OR source_id = ANY($5::text[]))
  AND ($6::text[] IS NULL OR severity = ANY($6::text[])) AND ($7::text[] IS NULL OR rule_key = ANY($7::text[]))`;
const parameters = (f: AlertFilter): unknown[] => [
  f.includeTestActivity,
  f.from ?? null,
  f.to ?? null,
  f.sourceIps ?? null,
  f.instanceIds ?? null,
  f.severities ?? null,
  f.ruleKeys ?? null,
];
/** The texts come from the catalogue. An alert stays readable if its rule is no longer in it. */
function withRule<T extends { rule: { key: string } }>(row: T): T & { rule: RuleText } {
  const { title, category, kind, unit, units } = ruleByKey(row.rule.key) ?? {
    title: row.rule.key,
    category: 'Commands' as const,
    kind: 'count' as const,
    unit: 'event',
    units: 'events',
  };
  return { ...row, rule: { ...row.rule, title, category, kind, unit, units } };
}

const MAX_MARKS = 200,
  MAX_FAILURES = 5000;
export class AlertRepository {
  constructor(
    private readonly db: Pick<pg.Pool, 'query'>,
    private readonly events: Pick<EventRepository, 'byIds'>,
  ) {}
  /** Newest first, by detection time. */
  async list(filter: AlertFilter, limit: number, after?: Position): Promise<Page<AlertSummary>> {
    const { rows } = await this.db.query(
      `SELECT ${columns} FROM hia.detection_alerts
      WHERE ${selected} AND ($8::timestamptz IS NULL OR (detected_at, alert_id) < ($8::timestamptz, $9::uuid))
      ORDER BY detected_at DESC, alert_id DESC LIMIT $10`,
      [...parameters(filter), after?.time ?? null, after?.id ?? null, limit + 1],
    );
    return toPage((rows as AlertSummary[]).map(withRule), limit, (a) => ({ time: a.detectedAt, id: a.alertId }));
  }
  /** Alerts that use this event as evidence, newest first. */
  async forEvent(eventId: string): Promise<AlertSummary[]> {
    return (
      await this.db.query(
        `SELECT ${columns} FROM hia.detection_alerts WHERE alert_id IN (SELECT alert_id FROM hia.detection_alert_evidence WHERE raw_event_id = $1)
      ORDER BY hia.detection_alerts.detected_at DESC, hia.detection_alerts.alert_id DESC LIMIT 20`,
        [eventId],
      )
    ).rows.map((row) => withRule(row as AlertSummary));
  }
  /** The events of each alert, for display. It changes nothing about detection. */
  async bursts(ids: readonly string[]): Promise<Record<string, Burst>> {
    return { ...(await this.evidenceBursts(ids)), ...(await this.loginBursts(ids)) };
  }
  private async evidenceBursts(ids: readonly string[]): Promise<Record<string, Burst>> {
    if (!ids.length) return {};
    const { rows } = await this.db.query(
      `SELECT a.alert_id::text AS id, count(*)::int AS count, true AS "countIsMinimum", ${micros('a.observed_to')} AS "lastAt",
        array_agg(GREATEST(0, round(extract(epoch FROM t.at - a.observed_from) * 1000))::int ORDER BY e.position) AS "offsetsMs"
      FROM hia.detection_alerts a JOIN hia.detection_alert_evidence e USING (alert_id) JOIN hia.normalized_events n USING (raw_event_id) JOIN hia.raw_events r ON r.publication_id = n.raw_event_id
        CROSS JOIN LATERAL (SELECT CASE WHEN n.occurred_at > r.received_at + interval '300 seconds' THEN r.received_at ELSE COALESCE(n.occurred_at, r.received_at) END AS at) t
      WHERE a.alert_id = ANY($1::uuid[]) AND a.rule_key <> ALL($2::text[]) GROUP BY a.alert_id`,
      [ids, LOGIN_RULES],
    );
    return Object.fromEntries((rows as Array<{ id: string } & Burst>).map(({ id, ...burst }) => [id, burst]));
  }
  /**
   * Every failed login that belongs to each alert. The evidence holds only those that met the threshold; the rule adds later ones to the same alert
   * until a full window passes without one. Read from the events for display; it changes nothing about detection. Looks at most one day ahead.
   */
  private async loginBursts(ids: readonly string[]): Promise<Record<string, Burst>> {
    if (!ids.length) return {};
    // Whether an event is a known test costs far more than the rest, so it is asked once for each event and not again for every alert of one source.
    const { rows } = await this.db.query(
      `WITH chosen AS MATERIALIZED (SELECT alert_id, source_id, honeypot_type, source_ip, scope, observed_from, window_seconds FROM hia.detection_alerts WHERE alert_id = ANY($1::uuid[]) AND rule_key = ANY($5::text[])
      ), streams AS (SELECT source_id, honeypot_type, source_ip, min(observed_from) AS earliest, max(observed_from) + interval '1 day' AS latest FROM chosen GROUP BY 1, 2, 3
      ), logins AS MATERIALIZED (
        SELECT s.source_id, s.honeypot_type, s.source_ip, n.raw_event_id, t.at, ${knownTestSql('$2', '$3', '$4')} AS test
        FROM streams s JOIN hia.normalized_events n ON n.source_ip = s.source_ip JOIN hia.raw_events r ON r.publication_id = n.raw_event_id AND r.source_id = s.source_id AND r.honeypot_type = s.honeypot_type
          CROSS JOIN LATERAL (SELECT CASE WHEN n.occurred_at > r.received_at + interval '300 seconds' THEN r.received_at ELSE COALESCE(n.occurred_at, r.received_at) END AS at) t
        WHERE n.original_event_type = 'cowrie.login.failed' AND n.category = 'authentication' AND t.at >= s.earliest AND t.at < s.latest
      ), failures AS (
        SELECT a.alert_id, a.observed_from, a.window_seconds, l.raw_event_id, l.at FROM chosen a JOIN logins l USING (source_id, honeypot_type, source_ip) WHERE a.scope = 'all' OR NOT l.test
      ), following AS (
        SELECT *, at - lag(at) OVER w >= window_seconds * interval '1 second' AS paused, row_number() OVER w AS n FROM failures WHERE at >= observed_from AND at < observed_from + interval '1 day' WINDOW w AS (PARTITION BY alert_id ORDER BY at, raw_event_id)
      ), burst AS (SELECT *, count(*) FILTER (WHERE paused) OVER (PARTITION BY alert_id ORDER BY n) AS pauses FROM following WHERE n <= ${MAX_FAILURES})
      SELECT alert_id::text AS id, count(*)::int AS count, ${micros('max(at)')} AS "lastAt", (array_agg(round(extract(epoch FROM at - observed_from) * 1000)::int ORDER BY n))[1:${MAX_MARKS}] AS "offsetsMs" FROM burst WHERE pauses = 0 GROUP BY alert_id`,
      [ids, ...knownTestParameters, LOGIN_RULES],
    );
    return Object.fromEntries(
      (rows as Array<{ id: string } & Omit<Burst, 'countIsMinimum'>>).map(({ id, ...burst }) => [
        id,
        { ...burst, countIsMinimum: burst.count === MAX_FAILURES },
      ]),
    );
  }
  async count(filter: AlertFilter): Promise<number> {
    return (
      await this.db.query(`SELECT count(*)::int AS n FROM hia.detection_alerts WHERE ${selected}`, parameters(filter))
    ).rows[0].n as number;
  }
  /** How many alerts each rule raised, most first. */
  async byRule(filter: AlertFilter): Promise<Array<{ key: string; title: string; severity: string; count: number }>> {
    const { rows } = await this.db.query(
      `SELECT rule_key AS key, severity, count(*)::int AS count FROM hia.detection_alerts WHERE ${selected} GROUP BY 1, 2 ORDER BY 3 DESC, 1`,
      parameters(filter),
    );
    return (rows as Array<{ key: string; severity: string; count: number }>).map((row) => ({
      ...row,
      title: ruleByKey(row.key)?.title ?? row.key,
    }));
  }
  async find(id: string): Promise<AlertDetails | null> {
    const row = (await this.db.query(`SELECT ${columns} FROM hia.detection_alerts WHERE alert_id = $1`, [id]))
      .rows[0] as AlertSummary | undefined;
    if (!row) return null;
    const alert = withRule(row),
      rule = ruleByKey(row.rule.key);
    const evidence = await this.db.query(
      'SELECT raw_event_id::text AS id FROM hia.detection_alert_evidence WHERE alert_id = $1 ORDER BY position',
      [id],
    );
    return {
      ...alert,
      rule: { ...alert.rule, explanation: rule?.explanation ?? '', meaning: rule?.meaning ?? '' },
      evidence: await this.events.byIds(evidence.rows.map((row: { id: string }) => row.id)),
    };
  }
}
