import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type pg from 'pg';
import { EXPECTED_CHECKS } from './check-catalog.js';
import type { AssessmentSummary } from './management.js';
import {
  AssuranceError,
  CHECK_STATUSES,
  instanceSchema,
  type Assessment,
  type CheckResult,
  type CheckStatus,
  type HoneypotInstance,
} from './model.js';
import { millis } from '../database/sql.js';

const instanceColumns = `instance_id AS "instanceId", name, honeypot_type AS "honeypotType", management_mode AS "managementMode",
  source_id AS "sourceId", connection, expected_services AS "expectedServices"`;

/** An assessment whose process died stays stored as running until something needs its place. */
export const notInterrupted = (table: string): string =>
  `CASE WHEN ${table}.state = 'running' AND clock_timestamp() >= ${table}.expires_at THEN 'interrupted' ELSE ${table}.state END`;

/** The stored result, except that an assessment without every expected check never counts as passed. `createReport` applies the same rule. */
export const shownResult = (
  table: string,
): string => `CASE WHEN ${table}.overall_result = 'Passed' AND (SELECT count(*) FROM hia.assessment_check_results e
  WHERE e.assessment_id = ${table}.assessment_id AND e.check_id IN (${EXPECTED_CHECKS.map((id) => `'${id}'`).join(', ')})) < ${EXPECTED_CHECKS.length} THEN 'Not Assessed' ELSE ${table}.overall_result END`;

export class AssuranceRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}

  /** Never changes an existing registration; a different definition is reported as a conflict. */
  async register(input: HoneypotInstance): Promise<'registered' | 'unchanged'> {
    const parsed = instanceSchema.safeParse(input);
    if (!parsed.success) throw new AssuranceError('Invalid instance definition');
    const i = parsed.data;
    const inserted = await this.db.query(
      `INSERT INTO hia.honeypot_instances
      (instance_id, name, honeypot_type, management_mode, source_id, connection, expected_services)
      VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb) ON CONFLICT DO NOTHING RETURNING instance_id`,
      [
        i.instanceId,
        i.name,
        i.honeypotType,
        i.managementMode,
        i.sourceId,
        JSON.stringify(i.connection),
        JSON.stringify(i.expectedServices),
      ],
    );
    if (inserted.rowCount) return 'registered';
    if (!isDeepStrictEqual(await this.find(i.instanceId), i)) {
      throw new AssuranceError('Instance ID or source identity is already registered with a different definition');
    }
    // Registering a removed honeypot again brings it back.
    const returned = await this.db.query(
      'UPDATE hia.honeypot_instances SET removed_at = NULL WHERE instance_id = $1 AND removed_at IS NOT NULL',
      [i.instanceId],
    );
    return returned.rowCount ? 'registered' : 'unchanged';
  }
  /** Without removed honeypots. `find` still knows them, because their assessments stay readable. */
  async list(): Promise<HoneypotInstance[]> {
    return (
      await this.db.query(
        `SELECT ${instanceColumns} FROM hia.honeypot_instances WHERE removed_at IS NULL ORDER BY instance_id`,
      )
    ).rows.map((row) => instanceSchema.parse(row));
  }
  async find(instanceId: string): Promise<HoneypotInstance | null> {
    const result = await this.db.query(`SELECT ${instanceColumns} FROM hia.honeypot_instances WHERE instance_id = $1`, [
      instanceId,
    ]);
    return result.rowCount ? instanceSchema.parse(result.rows[0]) : null;
  }

  async isRemoved(instanceId: string): Promise<boolean> {
    return !!(
      await this.db.query('SELECT 1 FROM hia.honeypot_instances WHERE instance_id = $1 AND removed_at IS NOT NULL', [
        instanceId,
      ])
    ).rowCount;
  }

  /** Refuses a second assessment of the same instance. The expiry releases one whose process died without recording it. */
  async start(instanceId: string, maximumMs: number): Promise<string> {
    const id = randomUUID();
    await this.db.query(
      "UPDATE hia.assessments SET state = 'interrupted' WHERE instance_id = $1 AND state = 'running' AND clock_timestamp() >= expires_at",
      [instanceId],
    );
    const result = await this.db.query(
      `INSERT INTO hia.assessments (assessment_id, instance_id, expires_at)
      VALUES ($1, $2, clock_timestamp() + $3::integer * interval '1 millisecond')
      ON CONFLICT (instance_id) WHERE state = 'running' DO NOTHING`,
      [id, instanceId, maximumMs],
    );
    if (!result.rowCount) throw new AssuranceError('An assessment of this instance is already running');
    return id;
  }
  async record(assessmentId: string, r: CheckResult): Promise<void> {
    await this.db.query(
      `INSERT INTO hia.assessment_check_results
      (assessment_id, check_id, category, status, started_at, ended_at, evidence, recommendation)
      VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
      [
        assessmentId,
        r.checkId,
        r.category,
        r.status,
        r.startedAt,
        r.endedAt,
        JSON.stringify(r.evidence),
        r.recommendation,
      ],
    );
  }
  /** Succeeds only for an unexpired running assessment holding every expected result. */
  async complete(assessmentId: string, overall: CheckStatus, expectedResults: number): Promise<boolean> {
    const result = await this.db.query(
      `UPDATE hia.assessments SET state = 'completed', completed_at = clock_timestamp(), overall_result = $2
      WHERE assessment_id = $1 AND state = 'running' AND clock_timestamp() < expires_at
        AND (SELECT count(*) FROM hia.assessment_check_results WHERE assessment_id = $1) = $3`,
      [assessmentId, overall, expectedResults],
    );
    return result.rowCount === 1;
  }
  async interrupt(assessmentId: string): Promise<void> {
    await this.db.query(
      "UPDATE hia.assessments SET state = 'interrupted' WHERE assessment_id = $1 AND state = 'running'",
      [assessmentId],
    );
  }
  async get(assessmentId: string): Promise<Assessment | null> {
    const result = await this.db.query(
      `SELECT assessment_id::text AS "assessmentId", instance_id AS "instanceId",
      ${millis('started_at')} AS "startedAt", ${millis('completed_at')} AS "completedAt",
      ${notInterrupted('assessments')} AS state, overall_result AS "overallResult" FROM hia.assessments WHERE assessment_id = $1`,
      [assessmentId],
    );
    if (!result.rowCount) return null;
    const checks = await this.db.query(
      `SELECT check_id AS "checkId", category, status, ${millis('started_at')} AS "startedAt",
      ${millis('ended_at')} AS "endedAt", evidence, recommendation
      FROM hia.assessment_check_results WHERE assessment_id = $1 ORDER BY started_at, check_id`,
      [assessmentId],
    );
    return { ...result.rows[0], checks: checks.rows } as Assessment;
  }
  async latestCompleted(instanceId: string): Promise<string | null> {
    const result = await this.db.query(
      `SELECT assessment_id::text AS id FROM hia.assessments WHERE instance_id = $1 AND state = 'completed'
      ORDER BY started_at DESC, assessment_id DESC LIMIT 1`,
      [instanceId],
    );
    return (result.rows[0]?.id as string | undefined) ?? null;
  }
  async history(instanceId: string, limit: number, before: string | null): Promise<AssessmentSummary[]> {
    const count = (status: CheckStatus): string =>
      `'${status}', (count(c.check_id) FILTER (WHERE c.status = '${status}'))::int`;
    const result = await this.db.query(
      `SELECT a.assessment_id::text AS "assessmentId", a.instance_id AS "instanceId", ${millis('a.started_at')} AS "startedAt",
        ${millis('a.completed_at')} AS "completedAt", ${notInterrupted('a')} AS state, ${shownResult('a')} AS "overallResult",
        jsonb_build_object(${CHECK_STATUSES.map(count).join(', ')}) AS counts
      FROM hia.assessments a LEFT JOIN hia.assessment_check_results c USING (assessment_id)
      WHERE a.instance_id = $1 AND ($3::uuid IS NULL OR (a.started_at, a.assessment_id) <
        (SELECT started_at, assessment_id FROM hia.assessments WHERE assessment_id = $3 AND instance_id = $1))
      GROUP BY a.assessment_id ORDER BY a.started_at DESC, a.assessment_id DESC LIMIT $2`,
      [instanceId, limit, before],
    );
    return result.rows as AssessmentSummary[];
  }
}
