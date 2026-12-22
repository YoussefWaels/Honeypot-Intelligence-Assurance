import type pg from 'pg';
import { analysisFilterSchema, type AnalysisFilter } from './filters.js';
import { selectedEventsSql, selectionParameters } from './selection.js';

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
}
