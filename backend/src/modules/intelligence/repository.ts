import type pg from 'pg';
import { analysisFilterSchema, type AnalysisFilter } from './filters.js';

// Evidence is documented in docs/intelligence.md; these IDs label synthetic publishers,
// not ordinary honeypot instances. The bounded window is based on occurrence time.
const syntheticSources = ['stage53-synthetic', 'stage65-broker-synthetic'];
const testStart = '2026-12-22T14:19:51.564Z';
const testEnd = '2026-12-22T14:20:00.158Z';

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
      SELECT n.category, n.original_event_type, n.protocol, n.source_ip,
        r.source_id, r.honeypot_type, COALESCE(n.occurred_at, r.received_at) AS analysis_time
      FROM hia.normalized_events n JOIN hia.raw_events r ON r.publication_id = n.raw_event_id
      WHERE ($1::timestamptz IS NULL OR COALESCE(n.occurred_at, r.received_at) >= $1)
        AND ($2::timestamptz IS NULL OR COALESCE(n.occurred_at, r.received_at) < $2)
        AND ($3::inet[] IS NULL OR n.source_ip = ANY($3::inet[]))
        AND ($4::text[] IS NULL OR r.source_id = ANY($4::text[]))
        AND ($5::text[] IS NULL OR r.honeypot_type = ANY($5::text[]))
        AND ($6::text[] IS NULL OR n.category = ANY($6::text[]))
        AND ($7::text[] IS NULL OR n.protocol = ANY($7::text[]))
        AND ($8::boolean = false OR (NOT (r.source_id = ANY($9::text[])) AND NOT (
          (r.source_id, r.honeypot_type) IN (('cowrie-lab', 'cowrie'), ('opencanary-lab', 'opencanary'))
          AND n.occurred_at IS NOT NULL AND n.occurred_at >= $10::timestamptz AND n.occurred_at <= $11::timestamptz)))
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
    [f.from ?? null, f.to ?? null, f.sourceIps ?? null, f.instanceIds ?? null, f.honeypotTypes ?? null,
      f.categories ?? null, f.services ?? null, f.scope === 'exclude-known-test', syntheticSources, testStart, testEnd]);
    return { scope: f.scope, ...result.rows[0] } as Statistics;
  }
}
