import type pg from 'pg';
import { analysisFilterSchema, type AnalysisFilter } from './filters.js';
import { selectedEventsSql, selectionParameters } from './selection.js';
import { seconds } from '../database/sql.js';

/** Cowrie says when a login fails. OpenCanary never accepts one, so each attempt that it records has failed. */
const failedLoginSql =
  "((honeypot_type = 'cowrie' AND original_event_type = 'cowrie.login.failed') OR (honeypot_type = 'opencanary' AND original_event_type IN ('2000', '3001')))";
const TOP_SOURCES = 5,
  MAX_SERVICES = 50,
  MAX_TYPES = 10;

export interface Count {
  value: string | null;
  count: number;
}
/** `services` holds one more than a report shows, to learn whether its list is cut. */
export interface Highlights {
  failedLogins: number;
  sources: Array<{ value: string; count: number }>;
  services: Array<{ instanceId: string; service: string | null; count: number }>;
}
/** Times are null without events. */
export interface SourceActivity {
  events: number;
  failedLogins: number;
  firstAt: string | null;
  lastAt: string | null;
  services: Count[];
  instances: Array<{ value: string; honeypotType: string; count: number }>;
  eventTypes: Count[];
}
export interface Totals {
  events: number;
  uniqueSourceIps: number;
  failedLogins: number;
  alerts: number;
}
export interface Week {
  /** Start of the first day. */
  from: string;
  hours: Array<{ start: string; count: number }>;
  /** A day is available if anything was delivered on it. Otherwise nobody knows whether its zero is real. */
  days: Array<{ start: string; available: boolean } & Totals>;
  totals: Totals;
  /** The same length of time a week earlier. Null unless something was delivered on every day of both weeks. */
  previous: Totals | null;
  instances: Array<{
    instanceId: string;
    events: number;
    uniqueSourceIps: number;
    alerts: number;
    days: Array<{ start: string; count: number; available: boolean }>;
    services: Count[];
  }>;
}

/** Summaries for the web pages. They count in the database and use the same selection as every other page. */
export class InsightsRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}

  async highlights(filter: AnalysisFilter): Promise<Highlights> {
    const { rows } = await this.db.query(
      `WITH selected AS MATERIALIZED (${selectedEventsSql})
      SELECT (SELECT count(*)::int FROM selected WHERE ${failedLoginSql}) AS "failedLogins",
        ARRAY(SELECT jsonb_build_object('value', host(source_ip), 'count', count(*)) FROM selected WHERE source_ip IS NOT NULL GROUP BY source_ip ORDER BY count(*) DESC, source_ip LIMIT ${TOP_SOURCES}) AS sources,
        ARRAY(SELECT jsonb_build_object('instanceId', source_id, 'service', protocol, 'count', count(*)) FROM selected GROUP BY source_id, protocol ORDER BY source_id, count(*) DESC, protocol LIMIT ${MAX_SERVICES + 1}) AS services`,
      selectionParameters(analysisFilterSchema.parse(filter)),
    );
    return rows[0] as Highlights;
  }

  /** What one selection, normally one source IP, did: when, on which honeypots and services, and the kinds of events. */
  async source(filter: AnalysisFilter): Promise<SourceActivity> {
    const { rows } = await this.db.query(
      `WITH selected AS MATERIALIZED (${selectedEventsSql})
      SELECT (SELECT count(*)::int FROM selected) AS events, (SELECT count(*)::int FROM selected WHERE ${failedLoginSql}) AS "failedLogins",
        (SELECT ${seconds('min(analysis_time)')} FROM selected) AS "firstAt", (SELECT ${seconds('max(analysis_time)')} FROM selected) AS "lastAt",
        ARRAY(SELECT jsonb_build_object('value', protocol, 'count', count(*)) FROM selected GROUP BY protocol ORDER BY count(*) DESC, protocol LIMIT ${MAX_TYPES}) AS services,
        ARRAY(SELECT jsonb_build_object('value', source_id, 'honeypotType', honeypot_type, 'count', count(*)) FROM selected GROUP BY source_id, honeypot_type ORDER BY count(*) DESC, source_id LIMIT 20) AS instances,
        ARRAY(SELECT jsonb_build_object('value', original_event_type, 'count', count(*)) FROM selected GROUP BY original_event_type ORDER BY count(*) DESC, original_event_type LIMIT ${MAX_TYPES}) AS "eventTypes"`,
      selectionParameters(analysisFilterSchema.parse(filter)),
    );
    return rows[0] as SourceActivity;
  }

  /** Today and the six days before it, in a time zone the database knows. An unknown zone is refused by the database. */
  async week(includeTestActivity: boolean, timeZone: string, now: number): Promise<Week> {
    const local = (days: number, unit = true): string =>
      `((${unit ? "date_trunc('day', $1::timestamptz AT TIME ZONE $2::text)" : '$1::timestamptz AT TIME ZONE $2::text'} - interval '${days} days') AT TIME ZONE $2::text)`;
    const bounds = (
      await this.db.query(
        `SELECT ${seconds(local(6))} AS "from", ${seconds(local(13))} AS "earlier", ${local(7, false)} AS "earlierTo"`,
        [new Date(now).toISOString(), timeZone],
      )
    ).rows[0] as { from: string; earlier: string; earlierTo: Date };
    const { rows } = await this.db.query(
      `WITH selected AS MATERIALIZED (
        SELECT source_id, honeypot_type, source_ip, protocol, analysis_time AS at, ${failedLoginSql} AS failed, date_trunc('day', analysis_time, $12::text) AS day FROM (${selectedEventsSql}) s
      ), current AS (SELECT * FROM selected WHERE at >= $13::timestamptz), earlier AS (SELECT * FROM selected WHERE at < $14::timestamptz),
      alerts AS MATERIALIZED (SELECT source_id, detected_at AS at, date_trunc('day', detected_at, $12::text) AS day FROM hia.detection_alerts WHERE detected_at >= $1::timestamptz AND (NOT $8::boolean OR scope = 'exclude-known-test')),
      covered AS MATERIALIZED (SELECT DISTINCT source_id, date_trunc('day', received_at, $12::text) AS day FROM hia.raw_events WHERE received_at >= $1::timestamptz AND source_id IN (SELECT source_id FROM hia.honeypot_instances)),
      days AS (SELECT generate_series($13::timestamptz AT TIME ZONE $12::text, $15::timestamptz AT TIME ZONE $12::text, interval '1 day') AT TIME ZONE $12::text AS day)
      SELECT ARRAY(SELECT jsonb_build_object('start', ${seconds('hour')}, 'count', n) FROM (SELECT date_trunc('hour', at, $12::text) AS hour, count(*) AS n FROM current GROUP BY 1) h ORDER BY hour) AS hours,
        ARRAY(SELECT jsonb_build_object('start', ${seconds('d.day')}, 'events', (SELECT count(*) FROM current c WHERE c.day = d.day), 'uniqueSourceIps', (SELECT count(DISTINCT source_ip) FROM current c WHERE c.day = d.day),
          'failedLogins', (SELECT count(*) FROM current c WHERE c.day = d.day AND failed), 'alerts', (SELECT count(*) FROM alerts a WHERE a.day = d.day), 'available', EXISTS (SELECT 1 FROM covered v WHERE v.day = d.day) OR EXISTS (SELECT 1 FROM current c WHERE c.day = d.day)) FROM days d ORDER BY d.day) AS days,
        jsonb_build_object('events', (SELECT count(*) FROM current), 'uniqueSourceIps', (SELECT count(DISTINCT source_ip) FROM current), 'failedLogins', (SELECT count(*) FROM current WHERE failed), 'alerts', (SELECT count(*) FROM alerts WHERE at >= $13::timestamptz)) AS totals,
        CASE WHEN (SELECT count(DISTINCT day) FROM covered WHERE day < $13::timestamptz) = 7 AND (SELECT count(DISTINCT day) FROM covered WHERE day >= $13::timestamptz) >= 7 THEN
          jsonb_build_object('events', (SELECT count(*) FROM earlier), 'uniqueSourceIps', (SELECT count(DISTINCT source_ip) FROM earlier), 'failedLogins', (SELECT count(*) FROM earlier WHERE failed), 'alerts', (SELECT count(*) FROM alerts WHERE at < $14::timestamptz)) END AS previous,
        ARRAY(SELECT jsonb_build_object('instanceId', i.instance_id, 'events', (SELECT count(*) FROM current c WHERE c.source_id = i.source_id), 'uniqueSourceIps', (SELECT count(DISTINCT source_ip) FROM current c WHERE c.source_id = i.source_id),
          'alerts', (SELECT count(*) FROM alerts a WHERE a.source_id = i.source_id AND a.at >= $13::timestamptz),
          'days', ARRAY(SELECT jsonb_build_object('start', ${seconds('d.day')}, 'count', (SELECT count(*) FROM current c WHERE c.source_id = i.source_id AND c.day = d.day),
            'available', EXISTS (SELECT 1 FROM covered v WHERE v.source_id = i.source_id AND v.day = d.day) OR EXISTS (SELECT 1 FROM current c WHERE c.source_id = i.source_id AND c.day = d.day)) FROM days d ORDER BY d.day),
          'services', ARRAY(SELECT jsonb_build_object('value', protocol, 'count', count(*)) FROM current c WHERE c.source_id = i.source_id GROUP BY protocol ORDER BY count(*) DESC, protocol LIMIT 20)) FROM hia.honeypot_instances i ORDER BY i.instance_id) AS instances`,
      [
        ...selectionParameters({ scope: includeTestActivity ? 'all' : 'exclude-known-test', from: bounds.earlier }),
        timeZone,
        bounds.from,
        bounds.earlierTo,
        new Date(now).toISOString(),
      ],
    );
    return { from: bounds.from, ...rows[0] } as Week;
  }

  /** The status of each check of these assessments, by check ID. */
  async checkResults(assessmentIds: readonly string[]): Promise<Record<string, Record<string, string>>> {
    const { rows } = await this.db.query(
      'SELECT assessment_id::text AS id, jsonb_object_agg(check_id, status) AS results FROM hia.assessment_check_results WHERE assessment_id = ANY($1::uuid[]) GROUP BY 1',
      [assessmentIds],
    );
    return Object.fromEntries(
      (rows as Array<{ id: string; results: Record<string, string> }>).map(({ id, results }) => [id, results]),
    );
  }
}
