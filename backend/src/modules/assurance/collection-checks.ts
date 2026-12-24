import { createHash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import type pg from 'pg';
import { testActivitySql, type TestActivity } from '../intelligence/test-activity.js';
import { judge, notAssessed, RERUN, type AssuranceCheck, type CheckOutcome, type Finding } from './checks.js';
import type { AssessmentInput, CollectionEvidence } from './input.js';
import type { Evidence, HoneypotInstance } from './model.js';

export const STORAGE_WAIT_MS = 45_000,
  POLL_MS = 500;
/** A logged event younger than this may simply not have arrived yet. */
export const TRANSIT_MS = 60_000;
const MAX_STORED = 50_000;

export interface TracedEvent {
  sourceId: string;
  honeypotType: string;
  rawEvent: string;
  receivedAt: Date;
  insertedAt: Date;
  /** Read through the normalized record's own reference to its raw event; null if there is no normalized record. */
  linkedRawEvent: string | null;
  failure: string | null;
  normalizedAt: Date | null;
  labelled: boolean;
  originalEventType: string | null;
  category: string | null;
  occurredAt: Date | null;
  originalTimestamp: string | null;
  sourceIp: string | null;
  sourcePort: number | null;
  destinationIp: string | null;
  destinationPort: number | null;
  protocol: string | null;
  sessionId: string | null;
  message: string | null;
  attributes: unknown;
}
export interface StoredEvents {
  sha256: string;
  count: number;
  firstTime: Date;
}

/** Read-only queries with the restricted application role. Event content is compared here and never returned as evidence. */
export class CollectionRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}
  async trace(marker: string, since: string): Promise<TracedEvent[]> {
    return (
      await this.db.query(
        `SELECT r.source_id AS "sourceId", r.honeypot_type AS "honeypotType", r.raw_event #>> '{}' AS "rawEvent",
        r.received_at AS "receivedAt", r.inserted_at AS "insertedAt",
        (SELECT linked.raw_event #>> '{}' FROM hia.raw_events linked WHERE linked.publication_id = n.raw_event_id) AS "linkedRawEvent",
        f.outcome || ': ' || f.reason AS failure, n.analysis_queued_at AS "normalizedAt", (n.raw_event_id IS NOT NULL AND ${testActivitySql}) AS labelled,
        n.original_event_type AS "originalEventType", n.category, n.occurred_at AS "occurredAt", n.original_timestamp AS "originalTimestamp",
        host(n.source_ip) AS "sourceIp", n.source_port AS "sourcePort", host(n.destination_ip) AS "destinationIp",
        n.destination_port AS "destinationPort", n.protocol, n.session_id AS "sessionId", n.message, n.attributes
      FROM hia.raw_events r LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id
        LEFT JOIN hia.normalization_failures f ON f.raw_event_id = r.publication_id
      WHERE r.received_at >= $2::timestamptz AND strpos(r.raw_event #>> '{}', $1) > 0
      ORDER BY r.inserted_at, r.publication_id LIMIT 20`,
        [marker, since],
      )
    ).rows as TracedEvent[];
  }
  async stored(sourceId: string, from: string): Promise<StoredEvents[]> {
    const { rows } = await this.db.query(
      `SELECT encode(sha256(convert_to(r.raw_event #>> '{}', 'UTF8')), 'hex') AS sha256, count(*)::int AS count,
        min(COALESCE(n.occurred_at, r.received_at)) AS "firstTime"
      FROM hia.raw_events r LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id
      WHERE r.source_id = $1 AND r.received_at >= $2::timestamptz - interval '5 minutes' GROUP BY 1 LIMIT $3`,
      [sourceId, from, MAX_STORED + 1],
    );
    if (rows.length > MAX_STORED) throw new Error('Too many stored events for one comparison');
    return rows as StoredEvents[];
  }
  /** Not attributable to one honeypot: the application role cannot read a quarantined message's source. */
  async quarantinedSince(from: string): Promise<number> {
    return Number(
      (await this.db.query('SELECT count(*) AS n FROM hia.quarantined_messages WHERE quarantined_at >= $1', [from]))
        .rows[0].n,
    );
  }
}

const STEPS = [
  'test event sent',
  'recorded by the honeypot',
  'forwarded by the collector',
  'raw event stored exactly',
  'normalized correctly',
  'linked to its raw event',
] as const;
type StepState = 'confirmed' | 'not confirmed' | 'not assessed';
const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

/** What the fixed interaction must produce, stated here rather than taken from the adapters under test. */
const EXPECTED = {
  ssh: { originalEventType: 'cowrie.login.failed', category: 'authentication', protocol: 'ssh' },
  http: { originalEventType: '3000', category: 'service interaction', protocol: 'http' },
  ftp: { originalEventType: '2000', category: 'authentication', protocol: 'ftp' },
} as const;
/** The first of these that the honeypot offers, as in interact() of infrastructure/assurance/assess.py. */
const contacted = ({ expectedServices }: HoneypotInstance): keyof typeof EXPECTED =>
  (['ssh', 'http', 'ftp'] as const).find((name) => expectedServices.some((service) => service.name === name)) ?? 'http';
const REQUIRED = { cowrie: ['originalTimestamp', 'sessionId', 'message'], opencanary: ['originalTimestamp'] } as const;

type Sent = NonNullable<CollectionEvidence['interaction']>;
function inspectNormalized(
  event: TracedEvent,
  instance: HoneypotInstance,
  sent: Sent,
): { missing: string[]; incorrect: string[] } {
  const expected: Record<string, unknown> = {
    ...EXPECTED[contacted(instance)],
    sourceIp: sent.clientAddress,
    sourcePort: sent.clientPort,
    destinationIp: sent.serverAddress,
    destinationPort: sent.serverPort,
  };
  const actual = event as unknown as Record<string, unknown>;
  const missing = [...Object.keys(expected), ...REQUIRED[instance.honeypotType], 'occurredAt'].filter(
    (field) => actual[field] == null,
  );
  const incorrect = Object.keys(expected).filter((field) => actual[field] != null && actual[field] !== expected[field]);
  // The honeypot stamps the event while the client is connected; a second covers rounding and late logging.
  const occurred = event.occurredAt?.getTime();
  if (
    occurred !== undefined &&
    (occurred < Date.parse(sent.sentAt) - 1000 || occurred > Date.parse(sent.endedAt) + 1000)
  )
    incorrect.push('occurredAt');
  let source: unknown;
  try {
    source = JSON.parse(event.rawEvent);
  } catch {
    /* Reported as incorrect attributes. */
  }
  if (!isDeepStrictEqual(event.attributes, source)) incorrect.push('attributes');
  if (event.sourceId !== instance.sourceId) incorrect.push('sourceId');
  if (event.honeypotType !== instance.honeypotType) incorrect.push('honeypotType');
  return { missing, incorrect };
}

export function evaluateTrace(
  instance: HoneypotInstance,
  collection: CollectionEvidence,
  events: readonly TracedEvent[],
  waitedMs: number,
): CheckOutcome {
  const sent = collection.interaction;
  if (!sent)
    return notAssessed(
      'test_event_not_confirmed_sent',
      'Check the expected services result, then run the assessment again.',
    );
  const { log, deliveries } = collection;
  const logged = log?.status === 'read' ? log.marked : null;
  const attributed = (e: TracedEvent): boolean =>
    e.sourceId === instance.sourceId && e.honeypotType === instance.honeypotType;
  const exact = (e: TracedEvent): boolean => sha256(e.rawEvent) === logged?.sha256;
  const copies = events.filter((e) => exact(e) && attributed(e));
  const event = copies[0] ?? events.find(exact) ?? events.find(attributed) ?? events[0];
  const findings: Finding[] = [];
  const state: StepState[] = ['confirmed'];
  const report = (step: number, value: StepState, finding: string): void => {
    state[step] = value;
    // Without a stored event, every step after the first unconfirmed one fails as a consequence.
    if (value === 'not confirmed' && (event || !findings.length))
      findings.push(['Failed', finding, 'Review the component after the last confirmed step.']);
  };

  // A stored copy also proves that the honeypot recorded the event, but not that the copy is exact.
  report(
    1,
    logged || event ? 'confirmed' : log?.status === 'read' ? 'not confirmed' : 'not assessed',
    'the honeypot log does not contain the test event',
  );
  const accepted = !!logged && !!deliveries?.lastAcceptedAt && deliveries.lastAcceptedAt >= logged.time;
  const held = !!logged?.buffered;
  const bufferKnown = log?.bufferStatus === 'read';
  // Only the backend creates stored events, using the collector's credentials. Without one, rely on the collector's own records.
  const forwarded: StepState =
    event || (accepted && bufferKnown && !held)
      ? 'confirmed'
      : held || (logged && deliveries && !accepted)
        ? 'not confirmed'
        : 'not assessed';
  report(
    2,
    state[1] === 'not confirmed' ? 'not confirmed' : forwarded,
    held
      ? "the test event is still in the collector's buffer"
      : `no accepted delivery of the test event is confirmed${bufferKnown ? '' : ", and the collector's buffer could not be read"}`,
  );
  report(
    3,
    event ? (!logged ? 'not assessed' : exact(event) ? 'confirmed' : 'not confirmed') : 'not confirmed',
    event
      ? 'the stored raw event differs from the honeypot log'
      : `the test event was not stored within ${Math.round(waitedMs / 1000)} seconds`,
  );
  const normalized = event && event.linkedRawEvent !== null;
  const { missing, incorrect } =
    event && normalized ? inspectNormalized(event, instance, sent) : { missing: [], incorrect: [] };
  if (event && !attributed(event))
    findings.push([
      'Failed',
      'the test event is attributed to a different source or honeypot type',
      "Check the collector's credentials and the ingestion source registry.",
    ]);
  report(
    4,
    normalized && !missing.length && !incorrect.length ? 'confirmed' : 'not confirmed',
    !normalized
      ? `there is no normalized record${event?.failure ? ` (${event.failure})` : ''}`
      : [
          missing.length ? `missing fields: ${missing.join(', ')}` : '',
          incorrect.length ? `incorrect fields: ${incorrect.join(', ')}` : '',
        ]
          .filter(Boolean)
          .join('; '),
  );
  report(
    5,
    normalized && event.linkedRawEvent === event.rawEvent ? 'confirmed' : 'not confirmed',
    'the raw event cannot be reached from a normalized record',
  );

  if (!sent.expected)
    findings.push([
      'Failed',
      'the honeypot did not respond to the test interaction as expected',
      'Review the honeypot service configuration.',
    ]);
  if (normalized && !event.labelled)
    findings.push([
      'Failed',
      'the test event is not recognized as test activity',
      'Treat it as test activity when reviewing statistics, and check the honeypot clock.',
    ]);
  if (copies.length > 1)
    findings.push([
      'Warning',
      `the test event was stored ${copies.length} times`,
      'Review collector retries around this time.',
    ]);
  if ((logged?.count ?? 0) > 1)
    findings.push([
      'Warning',
      `the honeypot logged the test event ${logged!.count} times`,
      'Review the honeypot logging configuration.',
    ]);

  const firstGap = state.findIndex((value) => value !== 'confirmed');
  const since = (time: Date | string | null | undefined): number | null =>
    time ? new Date(time).getTime() - Date.parse(sent.sentAt) : null;
  const evidence: Evidence = {
    steps: STEPS.map((step, i) => `${step}: ${state[i]}`),
    lastConfirmedStep: STEPS[firstGap < 0 ? STEPS.length - 1 : firstGap - 1]!,
    activityId: collection.activityId,
    sentAt: sent.sentAt,
    storedCopies: copies.length,
    excludedFromOperationalResults: event?.labelled ?? null,
    recordedAfterMs: since(logged?.time),
    receivedAfterMs: since(event?.receivedAt),
    storedAfterMs: since(event?.insertedAt),
    normalizedAfterMs: since(event?.normalizedAt),
    acceptedDeliveries: deliveries?.accepted ?? null,
    failedDeliveries: deliveries?.failed ?? null,
  };
  if (!findings.length && firstGap >= 0)
    return { status: 'Not Assessed', evidence: { ...evidence, reason: 'step_not_assessed' }, recommendation: RERUN };
  return judge(evidence, findings);
}

export interface GapInput {
  stored: readonly StoredEvents[];
  quarantined: number;
  /** Null when it could not be determined. */
  queuedMessages: number | null;
  processing: string | null;
}
/** Compares the honeypot's own log with stored raw events by content hash. */
export function evaluateGaps(
  collection: CollectionEvidence,
  { stored, quarantined, queuedMessages, processing }: GapInput,
): CheckOutcome {
  const { log } = collection;
  if (!log) return notAssessed('honeypot_log_not_collected', RERUN);
  if (log.status !== 'read')
    return notAssessed(`honeypot_log_${log.status}`, "Check the honeypot's log volume, then run the assessment again.");
  const readAt = Date.parse(log.readAt);
  const covered = log.entries.filter((entry) => entry.time >= log.coveredFrom);
  const groups = new Map<string, typeof covered>();
  for (const entry of covered) {
    const same = groups.get(entry.sha256);
    if (same) same.push(entry);
    else groups.set(entry.sha256, [entry]);
  }
  const counts = new Map(stored.map((s) => [s.sha256, s.count]));
  let duplicates = 0,
    inCollectorBuffer = 0,
    recent = 0;
  const absent: string[] = [];
  for (const [digest, entries] of groups) {
    const copies = counts.get(digest) ?? 0;
    duplicates += Math.max(0, copies - entries.length);
    for (const entry of entries.slice(copies)) {
      if (entry.buffered) inCollectorBuffer++;
      else if (readAt - Date.parse(entry.time) < TRANSIT_MS) recent++;
      else absent.push(entry.time);
    }
  }
  const paused = processing !== null && processing !== 'ready';
  // Queued messages cannot be read without consuming them, so they can only explain up to that many absent events.
  const possiblyQueued = Math.min(absent.length, (queuedMessages ?? 0) + (paused ? 1 : 0));
  const possiblyMissing = absent.length - possiblyQueued;
  const inTransit = inCollectorBuffer + recent + possiblyQueued;
  // Only events inside the compared range can be called unmatched.
  const unlogged = stored
    .filter(
      (s) => !groups.has(s.sha256) && s.firstTime.toISOString() > log.coveredFrom && s.firstTime.getTime() <= readAt,
    )
    .reduce((n, s) => n + s.count, 0);
  absent.sort();

  const findings: Finding[] = [];
  if (possiblyMissing)
    findings.push([
      'Warning',
      `${possiblyMissing} logged events have no stored copy (possible collection gap)`,
      'Compare the times with collector, backend and worker interruptions. The collector does not resend events it has already read.',
    ]);
  if (duplicates)
    findings.push([
      'Warning',
      `${duplicates} additional stored copies of logged events`,
      'Allow for duplicates when counting events, and review collector retries.',
    ]);
  if (unlogged)
    findings.push([
      'Warning',
      `${unlogged} stored events are not in the honeypot log`,
      'Confirm that the honeypot log was not changed or truncated.',
    ]);
  if (quarantined)
    findings.push([
      'Warning',
      `${quarantined} messages were quarantined during the period, across all honeypots`,
      'Review the quarantined messages.',
    ]);
  if (paused)
    findings.push([
      'Warning',
      `event processing is ${processing}, so stored events may be behind`,
      'Restore event processing, then run the assessment again.',
    ]);
  const uncovered = log.coveredFrom > log.periodFrom;
  const evidence: Evidence = {
    comparedFrom: log.coveredFrom,
    comparedTo: log.readAt,
    notAssessedPeriods: uncovered ? [`${log.periodFrom} to ${log.coveredFrom}: ${log.uncoveredReason}`] : [],
    unreadableLogLines: log.unreadableLines,
    rotatedFilesRead: log.rotatedFilesRead,
    loggedEvents: covered.length,
    matchedEvents: covered.length - inTransit - possiblyMissing,
    possiblyMissing,
    firstUnmatchedAt: absent[0] ?? null,
    lastUnmatchedAt: absent.at(-1) ?? null,
    duplicates,
    inTransit,
    inCollectorBuffer,
    recentlyLogged: recent,
    possiblyQueued,
    storedWithoutLogEntry: unlogged,
    quarantinedAllHoneypots: quarantined,
    queuedMessages,
    processing,
    collectorBuffer: log.bufferStatus,
    note: 'Compares only what the honeypot logged in this period. It does not prove complete collection.',
  };
  const reason =
    uncovered || log.unreadableLines
      ? 'period_partly_not_assessed'
      : inTransit
        ? 'events_in_transit'
        : queuedMessages === null || processing === null || log.bufferStatus !== 'read'
          ? 'processing_state_unavailable'
          : null;
  if (!findings.length && reason)
    return { status: 'Not Assessed', evidence: { ...evidence, reason }, recommendation: RERUN };
  return judge(evidence, findings);
}

export interface CollectionDependencies {
  input: AssessmentInput;
  repository: Pick<CollectionRepository, 'trace' | 'stored' | 'quarantinedSince'>;
  activity(activityId: string): Promise<TestActivity | null>;
  queueStatus?: () => Promise<{ messages: number; consumers: number }>;
  waitMs?: number;
  pollMs?: number;
}
export function createCollectionChecks({
  input,
  repository,
  activity,
  queueStatus,
  waitMs = STORAGE_WAIT_MS,
  pollMs = POLL_MS,
}: CollectionDependencies): AssuranceCheck[] {
  return [
    {
      id: 'pipeline.event-collection',
      category: 'pipeline',
      timeoutMs: waitMs + 15_000,
      run: async ({ instance, signal }) => {
        const collection = await input.collection(instance.instanceId);
        if (!collection.ok) return notAssessed(`collection_${collection.reason}`, RERUN);
        const { value } = collection;
        if (!value.activityId || !value.interaction)
          return evaluateTrace(instance, { ...value, interaction: null }, [], 0);
        const label = await activity(value.activityId);
        if (!label?.marker || label.instanceId !== instance.instanceId || label.assessmentId !== value.assessmentId)
          return notAssessed('test_activity_not_recorded', RERUN);
        const started = performance.now();
        const elapsed = (): number => performance.now() - started;
        // If the honeypot never logged it, nothing can arrive later, so look once.
        const wait = value.log?.status === 'read' && !value.log.marked ? 0 : waitMs;
        let events = await repository.trace(label.marker, label.startsAt);
        while (!events.length && elapsed() < wait && !signal.aborted) {
          await sleep(pollMs);
          events = await repository.trace(label.marker, label.startsAt);
        }
        return evaluateTrace(instance, value, events, elapsed());
      },
    },
    {
      id: 'pipeline.collection-gaps',
      category: 'pipeline',
      timeoutMs: 30_000,
      run: async ({ instance }) => {
        const collection = await input.collection(instance.instanceId);
        if (!collection.ok) return notAssessed(`collection_${collection.reason}`, RERUN);
        const { log } = collection.value;
        if (log?.status !== 'read')
          return evaluateGaps(collection.value, { stored: [], quarantined: 0, queuedMessages: null, processing: null });
        const snapshot = await input.snapshot(instance.instanceId);
        const status = snapshot.ok ? snapshot.value : null;
        // Read the queue before the stored events: one that is stored in between then matches instead of looking lost.
        const queuedMessages =
          (await queueStatus?.().then(
            (queue) => queue.messages,
            () => null,
          )) ?? null;
        return evaluateGaps(collection.value, {
          queuedMessages,
          stored: await repository.stored(instance.sourceId, log.coveredFrom),
          quarantined: await repository.quarantinedSince(log.periodFrom),
          processing:
            status?.containers.worker && status.containers.worker.status !== 'running'
              ? 'stopped'
              : (status?.workerStatus?.worker ?? null),
        });
      },
    },
  ];
}
