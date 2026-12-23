import { randomBytes, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import type pg from 'pg';
import { z } from 'zod';
import { millis } from '../database/sql.js';

/** Long enough for one bounded activity, short enough that a label cannot hide unrelated events for long. */
export const MAX_ACTIVITY_SECONDS = 600;

const time = (event: string, raw: string): string => `COALESCE(${event}.occurred_at, ${raw}.received_at)`;
const during = (event: string, raw: string): string =>
  `${time(event, raw)} >= t.starts_at AND ${time(event, raw)} < t.ends_at`;
/** The whole value of a client-supplied field must be the marker; text that merely contains it does not match. */
const carriesMarker = (event: string): string => `t.marker IN (${event}.attributes->>'username',
        ${event}.attributes#>>'{logdata,USERNAME}', ${event}.attributes#>>'{logdata,USERAGENT}')`;

/**
 * True when normalized event n (stored as raw event r) belongs to a recorded test activity. It must come from the labelled
 * instance within the label's time window, and either have the labelled address, carry the marker, or share a session with
 * an event that carries it. Another client on the same instance at the same time is therefore not matched.
 */
export const testActivitySql = `EXISTS (SELECT 1 FROM hia.test_activities t JOIN hia.honeypot_instances i ON i.instance_id = t.instance_id
      WHERE i.source_id = r.source_id AND i.honeypot_type = r.honeypot_type AND ${during('n', 'r')}
      AND (t.source_ip = n.source_ip OR ${carriesMarker('n')} OR (t.marker IS NOT NULL AND EXISTS (
        SELECT 1 FROM hia.normalized_events m JOIN hia.raw_events mr ON mr.publication_id = m.raw_event_id
        WHERE m.session_id = n.session_id AND m.source_ip = n.source_ip AND mr.source_id = r.source_id
          AND mr.honeypot_type = r.honeypot_type AND ${during('m', 'mr')} AND ${carriesMarker('m')}))))`;

const activitySchema = z
  .strictObject({
    purpose: z.enum(['service-probe', 'controlled-interaction', 'experiment']),
    instanceId: z.string().min(1),
    /** Required unless the activity is an experiment. */
    assessmentId: z.uuid().nullable(),
    /** Match one client address, or generate a one-time marker for the client to send. */
    match: z.union([z.strictObject({ address: z.string().refine((s) => isIP(s) !== 0) }), z.literal('marker')]),
    seconds: z.number().int().min(1).max(MAX_ACTIVITY_SECONDS),
  })
  .refine((a) => a.purpose === 'experiment' || a.assessmentId !== null, 'An assessment is required');
export type TestActivityInput = z.infer<typeof activitySchema>;
export interface TestActivity {
  activityId: string;
  purpose: TestActivityInput['purpose'];
  instanceId: string;
  assessmentId: string | null;
  marker: string | null;
  address: string | null;
  startsAt: string;
  endsAt: string;
}

const columns = `activity_id::text AS "activityId", purpose, instance_id AS "instanceId", assessment_id::text AS "assessmentId",
  marker, host(source_ip) AS address, ${millis('starts_at')} AS "startsAt", ${millis('ends_at')} AS "endsAt"`;

export class TestActivityRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}
  /**
   * Records a label that starts now. Wait for this to resolve before sending anything. The database sets the start, so
   * a label cannot cover earlier events, and labels cannot be changed or deleted by the application.
   */
  async record(input: TestActivityInput): Promise<TestActivity> {
    const a = activitySchema.parse(input);
    const result = await this.db.query(
      `INSERT INTO hia.test_activities
      (activity_id, purpose, instance_id, assessment_id, marker, source_ip, ends_at)
      SELECT $1::uuid, $2::text, $3::text, $4::uuid, $5::text, $6::inet, clock_timestamp() + $7::integer * interval '1 second'
      WHERE $4::uuid IS NULL OR EXISTS (SELECT 1 FROM hia.assessments
        WHERE assessment_id = $4 AND instance_id = $3 AND state = 'running' AND clock_timestamp() < expires_at)
      RETURNING ${columns}`,
      [
        randomUUID(),
        a.purpose,
        a.instanceId,
        a.assessmentId,
        a.match === 'marker' ? `hia-test-${randomBytes(16).toString('hex')}` : null,
        a.match === 'marker' ? null : a.match.address,
        a.seconds,
      ],
    );
    if (!result.rowCount) throw new Error('Assessment is not running for this instance');
    return result.rows[0] as TestActivity;
  }
  async find(activityId: string): Promise<TestActivity | null> {
    const result = await this.db.query(`SELECT ${columns} FROM hia.test_activities WHERE activity_id = $1`, [
      activityId,
    ]);
    return (result.rows[0] as TestActivity | undefined) ?? null;
  }
}
