import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type pg from 'pg';
import { AssuranceError, instanceSchema, type Assessment, type CheckResult, type CheckStatus, type HoneypotInstance } from './model.js';

const instanceColumns = `instance_id AS "instanceId", name, honeypot_type AS "honeypotType", management_mode AS "managementMode",
  source_id AS "sourceId", connection, expected_services AS "expectedServices"`;
const utc = (column: string): string => `to_char(${column} AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`;

export class AssuranceRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}

  /** Never changes an existing registration; a different definition is reported as a conflict. */
  async register(input: HoneypotInstance): Promise<'registered' | 'unchanged'> {
    const parsed = instanceSchema.safeParse(input);
    if (!parsed.success) throw new AssuranceError('Invalid instance definition');
    const i = parsed.data;
    const inserted = await this.db.query(`INSERT INTO hia.honeypot_instances
      (instance_id, name, honeypot_type, management_mode, source_id, connection, expected_services)
      VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb) ON CONFLICT DO NOTHING RETURNING instance_id`,
    [i.instanceId, i.name, i.honeypotType, i.managementMode, i.sourceId, JSON.stringify(i.connection), JSON.stringify(i.expectedServices)]);
    if (inserted.rowCount) return 'registered';
    if (!isDeepStrictEqual(await this.find(i.instanceId), i)) {
      throw new AssuranceError('Instance ID or source identity is already registered with a different definition');
    }
    return 'unchanged';
  }
  async list(): Promise<HoneypotInstance[]> {
    return (await this.db.query(`SELECT ${instanceColumns} FROM hia.honeypot_instances ORDER BY instance_id`)).rows
      .map((row) => instanceSchema.parse(row));
  }
  async find(instanceId: string): Promise<HoneypotInstance | null> {
    const result = await this.db.query(`SELECT ${instanceColumns} FROM hia.honeypot_instances WHERE instance_id = $1`, [instanceId]);
    return result.rowCount ? instanceSchema.parse(result.rows[0]) : null;
  }

  /** The expiry lets readers recognize an assessment whose process died without recording it. */
  async start(instanceId: string, maximumMs: number): Promise<string> {
    const id = randomUUID();
    await this.db.query(`INSERT INTO hia.assessments (assessment_id, instance_id, expires_at)
      VALUES ($1, $2, clock_timestamp() + $3::integer * interval '1 millisecond')`, [id, instanceId, maximumMs]);
    return id;
  }
  async record(assessmentId: string, r: CheckResult): Promise<void> {
    await this.db.query(`INSERT INTO hia.assessment_check_results
      (assessment_id, check_id, category, status, started_at, ended_at, evidence, recommendation)
      VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
    [assessmentId, r.checkId, r.category, r.status, r.startedAt, r.endedAt, JSON.stringify(r.evidence), r.recommendation]);
  }
  /** Succeeds only for an unexpired running assessment holding every expected result. */
  async complete(assessmentId: string, overall: CheckStatus, expectedResults: number): Promise<boolean> {
    const result = await this.db.query(`UPDATE hia.assessments SET state = 'completed', completed_at = clock_timestamp(), overall_result = $2
      WHERE assessment_id = $1 AND state = 'running' AND clock_timestamp() < expires_at
        AND (SELECT count(*) FROM hia.assessment_check_results WHERE assessment_id = $1) = $3`, [assessmentId, overall, expectedResults]);
    return result.rowCount === 1;
  }
  async interrupt(assessmentId: string): Promise<void> {
    await this.db.query("UPDATE hia.assessments SET state = 'interrupted' WHERE assessment_id = $1 AND state = 'running'", [assessmentId]);
  }
  async get(assessmentId: string): Promise<Assessment | null> {
    const result = await this.db.query(`SELECT assessment_id::text AS "assessmentId", instance_id AS "instanceId",
      ${utc('started_at')} AS "startedAt", ${utc('completed_at')} AS "completedAt",
      CASE WHEN state = 'running' AND clock_timestamp() >= expires_at THEN 'interrupted' ELSE state END AS state,
      overall_result AS "overallResult" FROM hia.assessments WHERE assessment_id = $1`, [assessmentId]);
    if (!result.rowCount) return null;
    const checks = await this.db.query(`SELECT check_id AS "checkId", category, status, ${utc('started_at')} AS "startedAt",
      ${utc('ended_at')} AS "endedAt", evidence, recommendation
      FROM hia.assessment_check_results WHERE assessment_id = $1 ORDER BY started_at, check_id`, [assessmentId]);
    return { ...result.rows[0], checks: checks.rows } as Assessment;
  }
}
