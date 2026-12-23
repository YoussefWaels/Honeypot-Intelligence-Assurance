import type pg from 'pg';
import type { AnalysisFilter } from './filters.js';
import { analysisFilterSchema } from './filters.js';
import { maskEvent, maskMessage } from './masking.js';
import { knownTestParameters, knownTestSql, selectedEventsSql, selectionParameters } from './selection.js';
import { micros, millis, seconds } from '../database/sql.js';

/** Position after the last item of a page: its exact time and ID. */
export interface Position {
  time: string;
  id: string;
}
export interface Page<T> {
  items: T[];
  next: Position | null;
}
export interface EventSummary {
  eventId: string;
  /** When it happened, or when it was received if the honeypot gave no time. */
  time: string;
  receivedAt: string;
  instanceId: string;
  honeypotType: string;
  eventType: string | null;
  category: string;
  service: string | null;
  sourceIp: string | null;
  sourcePort: number | null;
  destinationPort: number | null;
  sessionId: string | null;
  /** Masked and shortened. */
  message: string | null;
  testActivity: boolean;
}
/** Only events that share this address, or this session of this honeypot. */
export interface Relation {
  sourceIp?: string;
  session?: { id: string; instanceId: string };
}
export interface EventSearch {
  filters: AnalysisFilter;
  eventTypes?: string[];
  related?: Relation;
}
export interface FilterValues {
  instances: string[];
  eventTypes: string[];
  services: string[];
}
export interface EventDetails extends EventSummary {
  occurredAt: string | null;
  originalTimestamp: string | null;
  destinationIp: string | null;
  attributes: unknown;
}
/** For the CSV file. Values are masked like on the pages, but not shortened. */
export interface ExportedEvent extends Pick<
  EventSummary,
  'eventId' | 'time' | 'instanceId' | 'service' | 'eventType' | 'sourceIp' | 'sourcePort' | 'sessionId' | 'testActivity'
> {
  username: string | null;
  password: string | null;
  commandOrPath: string | null;
}
export interface RawEvent {
  eventId: string;
  receivedAt: string;
  instanceId: string;
  honeypotType: string;
  rawEvent: string;
}

const MESSAGE_SHOWN = 300;
/** Counting stops here, so a very large selection stays affordable. */
export const MAX_COUNT = 100_000;
const MAX_BUCKETS = 1000,
  EXPORT_BATCH = 50,
  MESSAGE_BATCH = 20;
const MAX_VALUES = 100,
  MAX_VALUE_LENGTH = 200;
const shared = `n.raw_event_id::text AS "eventId", ${micros('COALESCE(n.occurred_at, r.received_at)')} AS time, ${millis('r.received_at')} AS "receivedAt",
  r.source_id AS "instanceId", r.honeypot_type AS "honeypotType", n.original_event_type AS "eventType", n.category, n.protocol AS service,
  host(n.source_ip) AS "sourceIp", n.source_port AS "sourcePort", n.destination_port AS "destinationPort", n.session_id AS "sessionId"`;
const stored = 'hia.normalized_events n JOIN hia.raw_events r ON r.publication_id = n.raw_event_id';

/** Selected events that also match an event type or relation. Parameters 1 to 11 belong to the selection. */
const matchingSql = `SELECT s.raw_event_id, s.analysis_time FROM (${selectedEventsSql}) s
  WHERE ($12::text[] IS NULL OR s.original_event_type = ANY($12::text[])) AND ($13::inet IS NULL OR s.source_ip = $13::inet)
    AND ($14::text IS NULL OR (s.source_id = $15::text AND EXISTS (SELECT 1 FROM hia.normalized_events e WHERE e.raw_event_id = s.raw_event_id AND e.session_id = $14::text)))`;
const matchingParameters = ({ filters, eventTypes, related }: EventSearch): unknown[] => [
  ...selectionParameters(analysisFilterSchema.parse(filters)),
  eventTypes ?? null,
  related?.sourceIp ?? null,
  related?.session?.id ?? null,
  related?.session?.instanceId ?? null,
];

type WithoutMessage = Omit<EventSummary, 'message'>;
const shorten = (masked: string | null): string | null =>
  masked !== null && masked.length > MESSAGE_SHOWN ? `${masked.slice(0, MESSAGE_SHOWN).toWellFormed()}…` : masked;

/** Text that a honeypot recorded under one of these names, already masked. */
const recorded = (attributes: Record<string, unknown>, ...names: string[]): string | null =>
  names.map((name) => attributes[name]).find((value): value is string => typeof value === 'string') ?? null;
function toExported({
  attributes,
  eventId,
  time,
  instanceId,
  service,
  eventType,
  sourceIp,
  sourcePort,
  sessionId,
  testActivity,
}: EventSummary & { attributes: unknown }): ExportedEvent {
  const masked = (maskEvent(null, attributes).attributes ?? {}) as Record<string, unknown>,
    data = (masked.logdata && typeof masked.logdata === 'object' ? masked.logdata : {}) as Record<string, unknown>;
  return {
    eventId,
    time,
    instanceId,
    service,
    eventType,
    sourceIp,
    sourcePort,
    sessionId,
    testActivity,
    username: recorded(masked, 'username') ?? recorded(data, 'USERNAME'),
    password: recorded(masked, 'password') ?? recorded(data, 'PASSWORD'),
    commandOrPath: recorded(masked, 'input') ?? recorded(data, 'PATH') ?? recorded(masked, 'url'),
  };
}

/** Reads stored events for display. Everything except the raw event is masked; all of it remains untrusted text. */
export class EventRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}

  /** In time order. Events that arrive during paging do not shift later pages. */
  async list({
    limit,
    after,
    order,
    ...search
  }: EventSearch & { limit: number; after?: Position; order: 'newest' | 'oldest' }): Promise<Page<EventSummary>> {
    const [direction, beyond] = order === 'newest' ? ['DESC', '<'] : ['ASC', '>'];
    const { rows } = await this.db.query(
      `WITH matching AS (${matchingSql}), page AS (
        SELECT raw_event_id, analysis_time FROM matching WHERE $16::timestamptz IS NULL OR (analysis_time, raw_event_id) ${beyond} ($16::timestamptz, $17::uuid)
        ORDER BY analysis_time ${direction}, raw_event_id ${direction} LIMIT $18)
      SELECT ${shared}, ${knownTestSql('$9', '$10', '$11')} AS "testActivity"
      FROM page p JOIN hia.normalized_events n ON n.raw_event_id = p.raw_event_id JOIN hia.raw_events r ON r.publication_id = n.raw_event_id
      ORDER BY p.analysis_time ${direction}, p.raw_event_id ${direction}`,
      [...matchingParameters(search), after?.time ?? null, after?.id ?? null, limit + 1],
    );
    const page = toPage(rows as WithoutMessage[], limit, (e) => ({ time: e.time, id: e.eventId }));
    return { ...page, items: await this.withMessages(page.items) };
  }
  /**
   * Adds the messages, masked as in the details of an event. That needs the whole message and all attributes, because a secret can be
   * recognizable only by a part that a list does not show. They can be large, so only a few are read at a time.
   */
  private async withMessages(events: WithoutMessage[]): Promise<EventSummary[]> {
    const messages = new Map<string, string | null>();
    for (let start = 0; start < events.length; start += MESSAGE_BATCH) {
      const { rows } = await this.db.query(
        'SELECT n.raw_event_id::text AS id, n.message, n.attributes FROM hia.normalized_events n WHERE n.raw_event_id = ANY($1::uuid[]) AND n.message IS NOT NULL',
        [events.slice(start, start + MESSAGE_BATCH).map(({ eventId }) => eventId)],
      );
      for (const { id, message, attributes } of rows as Array<{ id: string; message: string; attributes: unknown }>)
        messages.set(id, shorten(maskMessage(message, attributes)));
    }
    return events.map((event) => ({ ...event, message: messages.get(event.eventId) ?? null }));
  }
  /** At most MAX_COUNT. */
  async count(search: EventSearch): Promise<number> {
    return (
      await this.db.query(
        `SELECT count(*)::int AS n FROM (${matchingSql} LIMIT ${MAX_COUNT}) counted`,
        matchingParameters(search),
      )
    ).rows[0].n as number;
  }
  /** Matching events per hour or day of a time zone, oldest first. Only the latest MAX_BUCKETS are returned. */
  async activity(
    search: EventSearch,
    bucket: 'hour' | 'day',
    timeZone: string,
  ): Promise<Array<{ start: string; count: number }>> {
    const { rows } = await this.db.query(
      `SELECT ${seconds('start')} AS start, count FROM (
        SELECT date_trunc($16, analysis_time, $17::text) AS start, count(*)::int AS count FROM (${matchingSql}) m GROUP BY 1 ORDER BY 1 DESC LIMIT ${MAX_BUCKETS}) b ORDER BY b.start`,
      [...matchingParameters(search), bucket, timeZone],
    );
    return rows as Array<{ start: string; count: number }>;
  }
  /** The IDs of the matching events in the order of `list`, from one point in time. */
  async ids({
    limit,
    order,
    ...search
  }: EventSearch & { limit: number; order: 'newest' | 'oldest' }): Promise<string[]> {
    const direction = order === 'newest' ? 'DESC' : 'ASC';
    return (
      await this.db.query(
        `SELECT raw_event_id::text AS id FROM (${matchingSql}) m ORDER BY analysis_time ${direction}, raw_event_id ${direction} LIMIT $16`,
        [...matchingParameters(search), limit],
      )
    ).rows.map((row: { id: string }) => row.id);
  }
  /** Reads a few events at a time, because the attributes of one can be large. */
  async *exported(ids: readonly string[]): AsyncGenerator<ExportedEvent[]> {
    for (let start = 0; start < ids.length; start += EXPORT_BATCH) {
      const { rows } = await this.db.query(
        `SELECT ${shared}, n.attributes, ${knownTestSql('$2', '$3', '$4')} AS "testActivity"
        FROM ${stored} WHERE n.raw_event_id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], n.raw_event_id)`,
        [ids.slice(start, start + EXPORT_BATCH), ...knownTestParameters],
      );
      yield (rows as Array<EventSummary & { attributes: unknown }>).map(toExported);
    }
  }
  /** What relates other events to this one, or null if it does not exist or has no such value. */
  async relation(id: string, by: 'source' | 'session'): Promise<Relation | null> {
    const { rows } = await this.db.query(
      `SELECT host(n.source_ip) AS "sourceIp", n.session_id AS id, r.source_id AS "instanceId" FROM ${stored} WHERE n.raw_event_id = $1`,
      [id],
    );
    const event = rows[0] as { sourceIp: string | null; id: string | null; instanceId: string } | undefined;
    if (by === 'source') return event?.sourceIp ? { sourceIp: event.sourceIp } : null;
    return event?.id ? { session: { id: event.id, instanceId: event.instanceId } } : null;
  }
  /** The values that stored events can be filtered by, in alphabetical order and at most MAX_VALUES of each. */
  async filterValues(): Promise<FilterValues> {
    const values = (column: string, from: string): string =>
      `ARRAY(SELECT DISTINCT ${column} FROM ${from} WHERE length(${column}) <= ${MAX_VALUE_LENGTH} ORDER BY 1 LIMIT ${MAX_VALUES})`;
    const { rows } = await this.db
      .query(`SELECT ${values('r.source_id', stored)} AS instances, ${values('n.original_event_type', 'hia.normalized_events n')} AS "eventTypes",
      ${values('n.protocol', 'hia.normalized_events n')} AS services`);
    return rows[0] as FilterValues;
  }
  /** In the order of the given IDs. */
  async byIds(ids: readonly string[]): Promise<EventSummary[]> {
    const { rows } = await this.db.query(
      `SELECT ${shared}, ${knownTestSql('$2', '$3', '$4')} AS "testActivity"
      FROM ${stored} WHERE n.raw_event_id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], n.raw_event_id)`,
      [ids, ...knownTestParameters],
    );
    return this.withMessages(rows as WithoutMessage[]);
  }
  async find(id: string): Promise<EventDetails | null> {
    const { rows } = await this.db.query(
      `SELECT ${shared}, n.message, n.attributes, ${millis('n.occurred_at')} AS "occurredAt",
        n.original_timestamp AS "originalTimestamp", host(n.destination_ip) AS "destinationIp", ${knownTestSql('$2', '$3', '$4')} AS "testActivity"
      FROM ${stored} WHERE n.raw_event_id = $1`,
      [id, ...knownTestParameters],
    );
    const event = rows[0] as EventDetails | undefined;
    return event ? { ...event, ...maskEvent(event.message, event.attributes) } : null;
  }
  /** The exact stored text, unmasked. Also finds events that could not be normalized. */
  async findRaw(id: string): Promise<RawEvent | null> {
    const { rows } = await this.db.query(
      `SELECT r.publication_id::text AS "eventId", ${millis('r.received_at')} AS "receivedAt",
        r.source_id AS "instanceId", r.honeypot_type AS "honeypotType", r.raw_event #>> '{}' AS "rawEvent"
      FROM hia.raw_events r WHERE r.publication_id = $1`,
      [id],
    );
    return (rows[0] as RawEvent | undefined) ?? null;
  }
}

/** Takes one more row than the page holds, to learn whether another page exists. */
export function toPage<T>(rows: T[], limit: number, position: (row: T) => Position): Page<T> {
  const items = rows.slice(0, limit),
    last = items.at(-1);
  return { items, next: rows.length > limit && last ? position(last) : null };
}
