import type pg from 'pg';
import { analysisFilterSchema, type AnalysisFilter } from './filters.js';
import { selectedEventsSql, selectionParameters } from './selection.js';

const MAX_POINTS = 1000;
export interface Statistics {
  scope: AnalysisFilter['scope'];
  total: string;
  uniqueSourceIps: string;
  breakdown: Array<{ kind: 'categories' | 'eventTypes' | 'services' | 'instances' | 'days'; value: string | null; extra: string | null; count: string }>;
}

/** One read-only statement provides a consistent snapshot across every breakdown. */
export class IntelligenceRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}

  async statistics(input: AnalysisFilter): Promise<Statistics> {
    const f = analysisFilterSchema.parse(input);
    const result = await this.db.query(`WITH selected AS (
      ${selectedEventsSql}
    ), breakdown AS (
      SELECT 'categories' AS kind, category AS value, NULL::text AS extra, count(*)::text AS count FROM selected GROUP BY category
      UNION ALL SELECT 'eventTypes', original_event_type, NULL, count(*)::text FROM selected GROUP BY original_event_type
      UNION ALL SELECT 'services', protocol, NULL, count(*)::text FROM selected GROUP BY protocol
      UNION ALL SELECT 'instances', source_id, honeypot_type, count(*)::text FROM selected GROUP BY source_id, honeypot_type
      UNION ALL SELECT 'days', to_char(analysis_time AT TIME ZONE 'UTC', 'YYYY-MM-DD'), NULL, count(*)::text FROM selected GROUP BY 2
    )
    SELECT (SELECT count(*)::text FROM selected) AS total,
      (SELECT count(DISTINCT source_ip)::text FROM selected) AS "uniqueSourceIps",
      COALESCE((SELECT jsonb_agg(jsonb_build_object('kind', kind, 'value', value, 'extra', extra, 'count', count)
        ORDER BY kind, value NULLS LAST, extra NULLS LAST) FROM breakdown), '[]'::jsonb) AS breakdown`,
    selectionParameters(f));
    return { scope: f.scope, ...result.rows[0] } as Statistics;
  }

  /**
   * Event counts per UTC hour or day, oldest first. Only the latest MAX_POINTS are returned.
   * A period without selected events has a count of 0 if a registered honeypot delivered anything in it, which shows that
   * collection was working. Otherwise it is omitted, because nothing shows whether it was quiet or not recorded.
   */
  async activity(input: AnalysisFilter, bucket: 'hour' | 'day'): Promise<Array<{ start: string; count: number }>> {
    const result = await this.db.query(`WITH selected AS (${selectedEventsSql}), counted AS (
        SELECT date_trunc($12, analysis_time, 'UTC') AS start, count(*)::int AS count FROM selected GROUP BY 1
      ), covered AS (
        SELECT DISTINCT date_trunc($12, r.received_at, 'UTC') AS start FROM hia.raw_events r WHERE ($1::timestamptz IS NULL OR r.received_at >= $1)
          AND ($2::timestamptz IS NULL OR r.received_at < $2) AND r.source_id IN (SELECT source_id FROM hia.honeypot_instances)
      ), buckets AS (
        SELECT start, COALESCE(count, 0) AS count FROM counted FULL JOIN covered USING (start) ORDER BY start DESC LIMIT $13)
      SELECT to_char(start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS start, count FROM buckets ORDER BY buckets.start`,
    [...selectionParameters(analysisFilterSchema.parse(input)), bucket, MAX_POINTS]);
    return result.rows as Array<{ start: string; count: number }>;
  }
}
