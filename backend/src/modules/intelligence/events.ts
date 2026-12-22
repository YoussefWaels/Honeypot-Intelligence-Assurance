import type pg from 'pg';
import type { AnalysisFilter } from './filters.js';
import { analysisFilterSchema } from './filters.js';
import { maskEvent } from './masking.js';
import { knownTestParameters, knownTestSql, selectedEventsSql, selectionParameters } from './selection.js';

/** Position after the last item of a page: its exact time and ID. */
export interface Position { time: string; id: string }
export interface Page<T> { items: T[]; next: Position | null }
export interface EventSummary {
  eventId: string;
  /** When it happened, or when it was received if the honeypot gave no time. */
  time: string;
  receivedAt: string; instanceId: string; honeypotType: string; eventType: string | null; category: string; service: string | null;
  sourceIp: string | null; sourcePort: number | null; destinationPort: number | null; sessionId: string | null;
  /** Masked and shortened. */
  message: string | null;
  testActivity: boolean;
}
export interface EventDetails extends EventSummary { occurredAt: string | null; originalTimestamp: string | null; destinationIp: string | null; attributes: unknown }
export interface RawEvent { eventId: string; receivedAt: string; instanceId: string; honeypotType: string; rawEvent: string }

const MESSAGE_READ = 2000, MESSAGE_SHOWN = 300;
export const micros = (column: string): string => `to_char(${column} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;
const millis = (column: string): string => `to_char(${column} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`;
const shared = `n.raw_event_id::text AS "eventId", ${micros('COALESCE(n.occurred_at, r.received_at)')} AS time, ${millis('r.received_at')} AS "receivedAt",
  r.source_id AS "instanceId", r.honeypot_type AS "honeypotType", n.original_event_type AS "eventType", n.category, n.protocol AS service,
  host(n.source_ip) AS "sourceIp", n.source_port AS "sourcePort", n.destination_port AS "destinationPort", n.session_id AS "sessionId"`;
// Only what masking a summary needs: attributes can be large, and a page holds many events.
const summary = `${shared}, left(n.message, ${MESSAGE_READ}) AS message, jsonb_strip_nulls(jsonb_build_object('password', left(n.attributes->>'password', 500),
  'logdataPassword', left(n.attributes#>>'{logdata,PASSWORD}', 500), 'realm', left(n.attributes->>'realm', 100))) AS attributes`;
const stored = 'hia.normalized_events n JOIN hia.raw_events r ON r.publication_id = n.raw_event_id';

function toSummary({ attributes, message, ...event }: EventSummary & { attributes: unknown }): EventSummary {
  const masked = maskEvent(message, attributes).message;
  return { ...event, message: masked !== null && masked.length > MESSAGE_SHOWN ? `${masked.slice(0, MESSAGE_SHOWN).toWellFormed()}…` : masked };
}

/** Reads stored events for display. Everything except the raw event is masked; all of it remains untrusted text. */
export class EventRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}

  /** In time order. Events that arrive during paging do not shift later pages. */
  async list({ filters, eventTypes, limit, after, order }: { filters: AnalysisFilter; eventTypes?: string[]; limit: number; after?: Position; order: 'newest' | 'oldest' }): Promise<Page<EventSummary>> {
    const [direction, beyond] = order === 'newest' ? ['DESC', '<'] : ['ASC', '>'];
    const { rows } = await this.db.query(`WITH selected AS (${selectedEventsSql}), page AS (
        SELECT raw_event_id, analysis_time FROM selected WHERE ($12::text[] IS NULL OR original_event_type = ANY($12::text[]))
          AND ($13::timestamptz IS NULL OR (analysis_time, raw_event_id) ${beyond} ($13::timestamptz, $14::uuid))
        ORDER BY analysis_time ${direction}, raw_event_id ${direction} LIMIT $15)
      SELECT ${summary}, ${knownTestSql('$9', '$10', '$11')} AS "testActivity"
      FROM page p JOIN hia.normalized_events n ON n.raw_event_id = p.raw_event_id JOIN hia.raw_events r ON r.publication_id = n.raw_event_id
      ORDER BY p.analysis_time ${direction}, p.raw_event_id ${direction}`,
    [...selectionParameters(analysisFilterSchema.parse(filters)), eventTypes ?? null, after?.time ?? null, after?.id ?? null, limit + 1]);
    return toPage((rows as Array<EventSummary & { attributes: unknown }>).map(toSummary), limit, (e) => ({ time: e.time, id: e.eventId }));
  }
  /** In the order of the given IDs. */
  async byIds(ids: readonly string[]): Promise<EventSummary[]> {
    const { rows } = await this.db.query(`SELECT ${summary}, ${knownTestSql('$2', '$3', '$4')} AS "testActivity"
      FROM ${stored} WHERE n.raw_event_id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], n.raw_event_id)`, [ids, ...knownTestParameters]);
    return (rows as Array<EventSummary & { attributes: unknown }>).map(toSummary);
  }
  async find(id: string): Promise<EventDetails | null> {
    const { rows } = await this.db.query(`SELECT ${shared}, n.message, n.attributes, ${millis('n.occurred_at')} AS "occurredAt",
        n.original_timestamp AS "originalTimestamp", host(n.destination_ip) AS "destinationIp", ${knownTestSql('$2', '$3', '$4')} AS "testActivity"
      FROM ${stored} WHERE n.raw_event_id = $1`, [id, ...knownTestParameters]);
    const event = rows[0] as EventDetails | undefined;
    return event ? { ...event, ...maskEvent(event.message, event.attributes) } : null;
  }
  /** The exact stored text, unmasked. Also finds events that could not be normalized. */
  async findRaw(id: string): Promise<RawEvent | null> {
    const { rows } = await this.db.query(`SELECT r.publication_id::text AS "eventId", ${millis('r.received_at')} AS "receivedAt",
        r.source_id AS "instanceId", r.honeypot_type AS "honeypotType", r.raw_event #>> '{}' AS "rawEvent"
      FROM hia.raw_events r WHERE r.publication_id = $1`, [id]);
    return (rows[0] as RawEvent | undefined) ?? null;
  }
}

/** Takes one more row than the page holds, to learn whether another page exists. */
export function toPage<T>(rows: T[], limit: number, position: (row: T) => Position): Page<T> {
  const items = rows.slice(0, limit), last = items.at(-1);
  return { items, next: rows.length > limit && last ? position(last) : null };
}
