import type pg from 'pg';
import { RULE_KEY } from './detection.js';
import { micros, toPage, type EventRepository, type EventSummary, type Page, type Position } from './events.js';

export const RULE = { key: RULE_KEY, title: 'Repeated failed authentication',
  explanation: 'Counts failed Cowrie logins from one source IP on one honeypot. An alert is raised when the threshold is reached within the time window. Further failures belong to the same alert until none arrive for a full window.' } as const;

/** The only severity the detection rule gives, which the database also enforces. */
export const SEVERITIES = ['medium'] as const;

export interface AlertSummary {
  alertId: string; severity: string; detectedAt: string; observedFrom: string; observedTo: string;
  instanceId: string; honeypotType: string; sourceIp: string; description: string; includesTestActivity: boolean;
  rule: { key: string; title: string; revisionId: string; threshold: number; windowSeconds: number };
}
export interface AlertDetails extends Omit<AlertSummary, 'rule'> { rule: AlertSummary['rule'] & { explanation: string }; evidence: EventSummary[] }
export interface AlertFilter { includeTestActivity: boolean; from?: string; to?: string; sourceIps?: string[]; instanceIds?: string[]; severities?: string[] }

const columns = `alert_id::text AS "alertId", severity, ${micros('detected_at')} AS "detectedAt", ${micros('observed_from')} AS "observedFrom", ${micros('observed_to')} AS "observedTo",
  source_id AS "instanceId", honeypot_type AS "honeypotType", host(source_ip) AS "sourceIp", description, scope = 'all' AS "includesTestActivity",
  jsonb_build_object('key', rule_key, 'title', '${RULE.title}', 'revisionId', rule_revision_id, 'threshold', threshold, 'windowSeconds', window_seconds) AS rule`;
const selected = `($1::boolean OR scope = 'exclude-known-test') AND ($2::timestamptz IS NULL OR detected_at >= $2) AND ($3::timestamptz IS NULL OR detected_at < $3)
  AND ($4::inet[] IS NULL OR source_ip = ANY($4::inet[])) AND ($5::text[] IS NULL OR source_id = ANY($5::text[]))
  AND ($6::text[] IS NULL OR severity = ANY($6::text[]))`;
const parameters = (f: AlertFilter): unknown[] => [f.includeTestActivity, f.from ?? null, f.to ?? null, f.sourceIps ?? null, f.instanceIds ?? null, f.severities ?? null];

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
