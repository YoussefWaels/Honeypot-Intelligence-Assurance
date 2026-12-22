import type { AnalysisFilter } from './filters.js';

// Shared by statistics and correlation; source attribution comes only from the raw envelope.
export const selectedEventsSql = `SELECT n.raw_event_id, n.category, n.original_event_type, n.protocol, n.source_ip,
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
      AND n.occurred_at IS NOT NULL AND n.occurred_at >= $10::timestamptz AND n.occurred_at <= $11::timestamptz)))`;

export function selectionParameters(f: AnalysisFilter): unknown[] {
  return [f.from ?? null, f.to ?? null, f.sourceIps ?? null, f.instanceIds ?? null, f.honeypotTypes ?? null,
    f.categories ?? null, f.services ?? null, f.scope === 'exclude-known-test',
    ['stage53-synthetic', 'stage65-broker-synthetic'], '2026-12-22T14:19:51.564Z', '2026-12-22T14:20:00.158Z'];
}
