import type pg from 'pg';
import { RULE_KEY } from './detection.js';
import { micros, toPage, type EventRepository, type EventSummary, type Page, type Position } from './events.js';
import { knownTestParameters, knownTestSql } from './selection.js';

export const RULE = { key: RULE_KEY, title: 'Repeated failed authentication',
  explanation: 'Counts failed Cowrie logins from one source IP on one honeypot. An alert is raised when the threshold is reached within the time window. Further failures belong to the same alert until none arrive for a full window.' } as const;

/** The only severity the detection rule gives, which the database also enforces. */
export const SEVERITIES = ['medium'] as const;

export interface AlertSummary {
  alertId: string; severity: string; detectedAt: string; observedFrom: string; observedTo: string;
  instanceId: string; honeypotType: string; sourceIp: string; description: string; includesTestActivity: boolean;
  rule: { key: string; title: string; revisionId: string; threshold: number; windowSeconds: number };
}
/** The failed logins of an alert, from its first event until none arrived for a full time window. */
export interface Burst { count: number; countIsMinimum: boolean; lastAt: string; /** Milliseconds after the first one, at most MAX_MARKS. */ offsetsMs: number[] }
/** Without any counted login, because they were labelled as test activity after the alert was raised, only its evidence is known. */
export const burstOf = (alert: Pick<AlertSummary, 'alertId' | 'observedTo' | 'rule'>, bursts: Readonly<Record<string, Burst>>): Burst =>
  bursts[alert.alertId] ?? { count: alert.rule.threshold, countIsMinimum: true, lastAt: alert.observedTo, offsetsMs: [] };
export interface AlertDetails extends Omit<AlertSummary, 'rule'> { rule: AlertSummary['rule'] & { explanation: string }; evidence: EventSummary[] }
export interface AlertFilter { includeTestActivity: boolean; from?: string; to?: string; sourceIps?: string[]; instanceIds?: string[]; severities?: string[] }

const columns = `alert_id::text AS "alertId", severity, ${micros('detected_at')} AS "detectedAt", ${micros('observed_from')} AS "observedFrom", ${micros('observed_to')} AS "observedTo",
  source_id AS "instanceId", honeypot_type AS "honeypotType", host(source_ip) AS "sourceIp", description, scope = 'all' AS "includesTestActivity",
  jsonb_build_object('key', rule_key, 'title', '${RULE.title}', 'revisionId', rule_revision_id, 'threshold', threshold, 'windowSeconds', window_seconds) AS rule`;
const selected = `($1::boolean OR scope = 'exclude-known-test') AND ($2::timestamptz IS NULL OR detected_at >= $2) AND ($3::timestamptz IS NULL OR detected_at < $3)
  AND ($4::inet[] IS NULL OR source_ip = ANY($4::inet[])) AND ($5::text[] IS NULL OR source_id = ANY($5::text[]))
  AND ($6::text[] IS NULL OR severity = ANY($6::text[]))`;
const parameters = (f: AlertFilter): unknown[] => [f.includeTestActivity, f.from ?? null, f.to ?? null, f.sourceIps ?? null, f.instanceIds ?? null, f.severities ?? null];

const MAX_MARKS = 200, MAX_FAILURES = 5000;
export class AlertRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>, private readonly events: Pick<EventRepository, 'byIds'>) {}
  /** Newest first, by detection time. */
  async list(filter: AlertFilter, limit: number, after?: Position): Promise<Page<AlertSummary>> {
    const { rows } = await this.db.query(`SELECT ${columns} FROM hia.detection_alerts
      WHERE ${selected} AND ($7::timestamptz IS NULL OR (detected_at, alert_id) < ($7::timestamptz, $8::uuid))
      ORDER BY detected_at DESC, alert_id DESC LIMIT $9`, [...parameters(filter), after?.time ?? null, after?.id ?? null, limit + 1]);
    return toPage(rows as AlertSummary[], limit, (a) => ({ time: a.detectedAt, id: a.alertId }));
  }
  /** Alerts that use this event as evidence, newest first. */
  async forEvent(eventId: string): Promise<AlertSummary[]> {
    return (await this.db.query(`SELECT ${columns} FROM hia.detection_alerts WHERE alert_id IN (SELECT alert_id FROM hia.detection_alert_evidence WHERE raw_event_id = $1)
      ORDER BY hia.detection_alerts.detected_at DESC, hia.detection_alerts.alert_id DESC LIMIT 20`, [eventId])).rows as AlertSummary[];
  }
  /**
   * Every failed login that belongs to each alert. The evidence holds only those that met the threshold; the rule adds later ones to the same alert
   * until a full window passes without one. Read from the events for display; it changes nothing about detection. Looks at most one day ahead.
   */
  async bursts(ids: readonly string[]): Promise<Record<string, Burst>> {
    if (!ids.length) return {};
    // Whether an event is a known test costs far more than the rest, so it is asked once for each event and not again for every alert of one source.
    const { rows } = await this.db.query(`WITH chosen AS MATERIALIZED (SELECT alert_id, source_id, honeypot_type, source_ip, scope, observed_from, window_seconds FROM hia.detection_alerts WHERE alert_id = ANY($1::uuid[])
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
      SELECT alert_id::text AS id, count(*)::int AS count, ${micros('max(at)')} AS "lastAt", (array_agg(round(extract(epoch FROM at - observed_from) * 1000)::int ORDER BY n))[1:${MAX_MARKS}] AS "offsetsMs" FROM burst WHERE pauses = 0 GROUP BY alert_id`, [ids, ...knownTestParameters]);
    return Object.fromEntries((rows as Array<{ id: string } & Omit<Burst, 'countIsMinimum'>>).map(({ id, ...burst }) => [id, { ...burst, countIsMinimum: burst.count === MAX_FAILURES }]));
  }
  async count(filter: AlertFilter): Promise<number> {
    return (await this.db.query(`SELECT count(*)::int AS n FROM hia.detection_alerts WHERE ${selected}`, parameters(filter))).rows[0].n as number;
  }
  async find(id: string): Promise<AlertDetails | null> {
    const alert = (await this.db.query(`SELECT ${columns} FROM hia.detection_alerts WHERE alert_id = $1`, [id])).rows[0] as AlertSummary | undefined;
    if (!alert) return null;
    const evidence = await this.db.query('SELECT raw_event_id::text AS id FROM hia.detection_alert_evidence WHERE alert_id = $1 ORDER BY position', [id]);
    return { ...alert, rule: { ...alert.rule, explanation: RULE.explanation }, evidence: await this.events.byIds(evidence.rows.map((row: { id: string }) => row.id)) };
  }
}
