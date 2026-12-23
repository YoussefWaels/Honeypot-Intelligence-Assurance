import type pg from 'pg';
import { z } from 'zod';
import { analysisFilterSchema, type AnalysisFilter } from './filters.js';
import { selectedEventsSql, selectionParameters } from './selection.js';
import { micros } from '../database/sql.js';

const MAX_EVENTS = 5000;
export class SelectionTooLargeError extends Error {}
const correlationSchema = z
  .strictObject({
    filters: analysisFilterSchema,
    windowSeconds: z.number().int().min(1).max(86400),
  })
  .refine(
    ({ filters }) =>
      !!filters.from && !!filters.to && Date.parse(filters.to) - Date.parse(filters.from) <= 31 * 86400_000,
    'Correlation requires a time range no longer than 31 days',
  );
export type CorrelationOptions = z.input<typeof correlationSchema>;

export interface CorrelationEvent {
  publicationId: string;
  time: string;
  instanceId: string;
  honeypotType: string;
  category: string;
  protocol: string | null;
}
interface SelectedEvent extends CorrelationEvent {
  sourceIp: string;
  timeMicros: string;
}
export interface Correlation {
  sourceIp: string;
  from: string;
  to: string;
  eventCount: number;
  instances: Array<{ instanceId: string; honeypotType: string }>;
  categories: string[];
  protocols: string[];
  summary: string;
  evidence: CorrelationEvent[];
}
export interface CorrelationResult {
  scope: AnalysisFilter['scope'];
  correlations: Correlation[];
}

// Input is ordered by PostgreSQL time and UUID, including sub-millisecond precision.
export function groupCorrelations(rows: SelectedEvent[], windowSeconds: number): Correlation[] {
  const byIp = new Map<string, SelectedEvent[]>();
  for (const row of rows) {
    const group = byIp.get(row.sourceIp) ?? [];
    group.push(row);
    byIp.set(row.sourceIp, group);
  }
  const groups: Array<{ firstMicros: bigint; firstId: string; value: Correlation }> = [];
  const width = BigInt(windowSeconds) * 1_000_000n;
  for (const [sourceIp, events] of byIp) {
    for (let start = 0; start < events.length;) {
      const first = events[start]!;
      let end = start + 1;
      while (end < events.length && BigInt(events[end]!.timeMicros) - BigInt(first.timeMicros) < width) end++;
      const slice = events.slice(start, end);
      const instanceIds = new Set(slice.map((event) => event.instanceId));
      if (instanceIds.size >= 2) {
        const instances = [
          ...new Map(
            slice.map(({ instanceId, honeypotType }) => [
              JSON.stringify([instanceId, honeypotType]),
              { instanceId, honeypotType },
            ]),
          ).values(),
        ].sort((a, b) =>
          a.instanceId < b.instanceId
            ? -1
            : a.instanceId > b.instanceId
              ? 1
              : a.honeypotType < b.honeypotType
                ? -1
                : a.honeypotType > b.honeypotType
                  ? 1
                  : 0,
        );
        const categories = [...new Set(slice.map((event) => event.category))].sort();
        const protocols = [
          ...new Set(slice.flatMap((event) => (event.protocol === null ? [] : [event.protocol]))),
        ].sort();
        const evidence = slice.map(({ publicationId, time, instanceId, honeypotType, category, protocol }) => ({
          publicationId,
          time,
          instanceId,
          honeypotType,
          category,
          protocol,
        }));
        groups.push({
          firstMicros: BigInt(first.timeMicros),
          firstId: first.publicationId,
          value: {
            sourceIp,
            from: first.time,
            to: slice[slice.length - 1]!.time,
            eventCount: slice.length,
            instances,
            categories,
            protocols,
            summary: `${slice.length} potentially related events from one source IP were observed across ${instanceIds.size} honeypot instances.`,
            evidence,
          },
        });
      }
      start = end;
    }
  }
  groups.sort((a, b) =>
    a.firstMicros < b.firstMicros ? -1 : a.firstMicros > b.firstMicros ? 1 : a.firstId.localeCompare(b.firstId),
  );
  return groups.map(({ value }) => value);
}

export class CorrelationRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}
  async correlate(input: CorrelationOptions): Promise<CorrelationResult> {
    const { filters, windowSeconds } = correlationSchema.parse(input);
    const result = await this.db.query(
      `WITH selected AS (${selectedEventsSql})
      SELECT raw_event_id::text AS "publicationId", host(source_ip) AS "sourceIp",
        ${micros('analysis_time')} AS time,
        (extract(epoch FROM analysis_time) * 1000000)::bigint::text AS "timeMicros",
        source_id AS "instanceId", honeypot_type AS "honeypotType", category, protocol
      FROM selected WHERE source_ip IS NOT NULL
      ORDER BY analysis_time, raw_event_id LIMIT $12`,
      [...selectionParameters(filters), MAX_EVENTS + 1],
    );
    if (result.rows.length > MAX_EVENTS)
      throw new SelectionTooLargeError('Correlation selection exceeds 5000 events; narrow the filters');
    return { scope: filters.scope, correlations: groupCorrelations(result.rows as SelectedEvent[], windowSeconds) };
  }
}
