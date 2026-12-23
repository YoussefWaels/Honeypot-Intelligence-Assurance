import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import { z } from 'zod';
import { describeCheck, missingChecks } from './check-catalog.js';
import {
  AssuranceError,
  CHECK_STATUSES,
  identifierSchema,
  type Assessment,
  type CheckResult,
  type CheckStatus,
  type HoneypotInstance,
} from './model.js';
import { millis } from '../database/sql.js';
import { notInterrupted, shownResult, type AssuranceRepository } from './repository.js';

/** A request nobody has processed by then is abandoned, so a forgotten one cannot start an assessment much later. */
export const REQUEST_TTL_SECONDS = 24 * 3600;
export const MAX_HISTORY = 100;

export interface AssessmentRequest {
  requestId: string;
  instanceId: string;
  requestedAt: string;
  expiresAt: string;
  /** Pending until a host-side runner claims it; then the state of its assessment. */
  state: 'pending' | 'expired' | Assessment['state'];
  /** Null until claimed. */
  assessmentId: string | null;
  startedAt: string | null;
  completedAt: string | null;
  overallResult: CheckStatus | null;
}
export type StatusCounts = Record<CheckStatus, number>;
export interface AssessmentSummary extends Omit<Assessment, 'checks'> {
  counts: StatusCounts;
}
export interface ReportedCheck extends CheckResult {
  title: string;
  explanation: string;
  findings: string[];
}
export interface AssessmentReport extends AssessmentSummary {
  instance: Pick<HoneypotInstance, 'instanceId' | 'name' | 'honeypotType'>;
  /** Always listed separately, because a Failed or Warning overall result does not mention them. */
  notAssessed: string[];
  notes: string[];
  checks: ReportedCheck[];
}
export type CheckChange =
  'unchanged' | 'improved' | 'worsened' | 'now assessed' | 'no longer assessed' | 'only in earlier' | 'only in later';
export interface CheckComparison {
  checkId: string;
  title: string;
  change: CheckChange;
  /** Two results with the same status can still have different findings. */
  findingsChanged: boolean;
  earlier: ReportedCheck | null;
  later: ReportedCheck | null;
}
export interface AssessmentComparison {
  instanceId: string;
  earlier: AssessmentSummary;
  later: AssessmentSummary;
  checks: CheckComparison[];
}

export const REPORT_NOTE =
  'These checks cover only what they describe. Passing does not prove that the honeypot is fully secure or that attackers cannot detect it.';

const requestColumns = `r.request_id::text AS "requestId", r.instance_id AS "instanceId", ${millis('r.requested_at')} AS "requestedAt", ${millis('r.expires_at')} AS "expiresAt",
  CASE WHEN r.state = 'claimed' THEN ${notInterrupted('a')} WHEN r.state = 'pending' AND clock_timestamp() >= r.expires_at THEN 'expired' ELSE r.state END AS state,
  a.assessment_id::text AS "assessmentId", ${millis('a.started_at')} AS "startedAt", ${millis('a.completed_at')} AS "completedAt", ${shownResult('a')} AS "overallResult"`;

export class AssessmentRequestRepository {
  constructor(private readonly db: Pick<pg.Pool, 'query'>) {}
  private async expire(): Promise<void> {
    await this.db.query(
      "UPDATE hia.assessment_requests SET state = 'expired' WHERE state = 'pending' AND clock_timestamp() >= expires_at",
    );
  }
  /** One pending request per instance: asking again returns the existing one. */
  async create(instanceId: string, ttlSeconds = REQUEST_TTL_SECONDS): Promise<AssessmentRequest> {
    await this.expire();
    // The pending request can be claimed between the two statements, in which case another attempt succeeds.
    for (let attempt = 0; attempt < 3; attempt++) {
      const id = randomUUID();
      const inserted = await this.db.query(
        `INSERT INTO hia.assessment_requests (request_id, instance_id, expires_at)
        VALUES ($1, $2, clock_timestamp() + $3::integer * interval '1 second') ON CONFLICT (instance_id) WHERE state = 'pending' DO NOTHING`,
        [id, instanceId, ttlSeconds],
      );
      const existing = inserted.rowCount
        ? null
        : await this.db.query(
            "SELECT request_id::text AS id FROM hia.assessment_requests WHERE instance_id = $1 AND state = 'pending'",
            [instanceId],
          );
      const request = inserted.rowCount
        ? await this.get(id)
        : existing?.rowCount
          ? await this.get(existing.rows[0].id as string)
          : null;
      if (request) return request;
    }
    throw new AssuranceError('The assessment could not be requested. Try again', 'conflict');
  }
  async get(requestId: string): Promise<AssessmentRequest | null> {
    const result = await this.db.query(
      `SELECT ${requestColumns} FROM hia.assessment_requests r LEFT JOIN hia.assessments a USING (assessment_id) WHERE r.request_id = $1`,
      [requestId],
    );
    return (result.rows[0] as AssessmentRequest | undefined) ?? null;
  }
  /** The most recent request in any state; null if there is none. */
  async latest(instanceId: string): Promise<AssessmentRequest | null> {
    const result = await this.db.query(
      `SELECT ${requestColumns} FROM hia.assessment_requests r LEFT JOIN hia.assessments a USING (assessment_id) WHERE r.instance_id = $1
      ORDER BY r.requested_at DESC, r.request_id DESC LIMIT 1`,
      [instanceId],
    );
    return (result.rows[0] as AssessmentRequest | undefined) ?? null;
  }
  /**
   * Takes the oldest pending request for one of the runner's instances and creates its assessment in the same statement.
   * Competing runners cannot take the same request, and an instance that is already being assessed is passed over.
   */
  async claim(
    instanceIds: readonly string[],
    maximumMs: number,
  ): Promise<{ requestId: string; assessmentId: string; instanceId: string } | null> {
    await this.expire();
    await this.db.query(
      "UPDATE hia.assessments SET state = 'interrupted' WHERE state = 'running' AND clock_timestamp() >= expires_at",
    );
    const result = await this.db.query(
      `WITH next AS (
        SELECT request_id, instance_id FROM hia.assessment_requests r
        WHERE state = 'pending' AND clock_timestamp() < expires_at AND instance_id = ANY($2::text[])
          AND NOT EXISTS (SELECT 1 FROM hia.assessments a WHERE a.instance_id = r.instance_id AND a.state = 'running')
          AND NOT EXISTS (SELECT 1 FROM hia.honeypot_operations o WHERE o.instance_id = r.instance_id AND o.state = 'running')
        ORDER BY requested_at, request_id LIMIT 1 FOR UPDATE SKIP LOCKED
      ), created AS (
        INSERT INTO hia.assessments (assessment_id, instance_id, expires_at)
        SELECT $1::uuid, instance_id, clock_timestamp() + $3::integer * interval '1 millisecond' FROM next
        ON CONFLICT (instance_id) WHERE state = 'running' DO NOTHING RETURNING assessment_id, instance_id
      )
      UPDATE hia.assessment_requests r SET state = 'claimed', assessment_id = created.assessment_id
      FROM next, created WHERE r.request_id = next.request_id
      RETURNING r.request_id::text AS "requestId", r.assessment_id::text AS "assessmentId", r.instance_id AS "instanceId"`,
      [randomUUID(), instanceIds, maximumMs],
    );
    return (result.rows[0] as { requestId: string; assessmentId: string; instanceId: string } | undefined) ?? null;
  }
}

function countStatuses(checks: readonly { status: CheckStatus }[]): StatusCounts {
  return Object.fromEntries(
    CHECK_STATUSES.map((status) => [status, checks.filter((c) => c.status === status).length]),
  ) as StatusCounts;
}
function reportCheck(check: CheckResult): ReportedCheck {
  const { findings, reason } = check.evidence;
  return {
    ...check,
    ...describeCheck(check.checkId),
    findings: Array.isArray(findings)
      ? findings
      : typeof reason === 'string'
        ? [`Not assessed: ${reason.replaceAll('_', ' ')}`]
        : [],
    recommendation:
      check.recommendation ??
      (check.status === 'Failed' ? 'Review the evidence and correct the cause, then run the assessment again.' : null),
  };
}
export function createReport(assessment: Assessment, instance: HoneypotInstance): AssessmentReport {
  const checks = assessment.checks.map(reportCheck);
  const notAssessed = checks.filter((c) => c.status === 'Not Assessed').map((c) => c.checkId);
  const notes = [REPORT_NOTE],
    missing = assessment.state === 'completed' ? missingChecks(checks.map((c) => c.checkId)) : [];
  if (missing.length)
    notes.unshift(
      `${missing.length === 1 ? '1 expected check is' : `${missing.length} expected checks are`} missing from this assessment: ${missing.map((id) => describeCheck(id).title).join(', ')}. Their results are unknown.`,
    );
  if (assessment.state !== 'completed')
    notes.unshift(`This assessment is ${assessment.state}, so it has no overall result and checks may be missing.`);
  if (notAssessed.length)
    notes.unshift(
      notAssessed.length === 1
        ? '1 check was not assessed. Its result is unknown, whatever the overall result.'
        : `${notAssessed.length} checks were not assessed. Their results are unknown, whatever the overall result.`,
    );
  const overallResult =
    missing.length && assessment.overallResult === 'Passed' ? 'Not Assessed' : assessment.overallResult;
  return {
    ...assessment,
    overallResult,
    instance: { instanceId: instance.instanceId, name: instance.name, honeypotType: instance.honeypotType },
    counts: countStatuses(checks),
    notAssessed,
    notes,
    checks,
  };
}

const RANK: Readonly<Record<CheckStatus, number>> = { Passed: 0, Warning: 1, Failed: 2, 'Not Assessed': 3 };
function change(earlier: ReportedCheck | null, later: ReportedCheck | null): CheckChange {
  if (!earlier) return 'only in later';
  if (!later) return 'only in earlier';
  if (earlier.status === later.status) return 'unchanged';
  // An unknown result is neither better nor worse than a known one.
  if (earlier.status === 'Not Assessed') return 'now assessed';
  if (later.status === 'Not Assessed') return 'no longer assessed';
  return RANK[later.status] < RANK[earlier.status] ? 'improved' : 'worsened';
}
function summarize({
  assessmentId,
  instanceId,
  startedAt,
  completedAt,
  state,
  overallResult,
  counts,
}: AssessmentReport): AssessmentSummary {
  return { assessmentId, instanceId, startedAt, completedAt, state, overallResult, counts };
}
export function compareReports(earlier: AssessmentReport, later: AssessmentReport): AssessmentComparison {
  const ids = [...new Set([...earlier.checks, ...later.checks].map((c) => c.checkId))];
  return {
    instanceId: earlier.instanceId,
    earlier: summarize(earlier),
    later: summarize(later),
    checks: ids.map((checkId) => {
      const before = earlier.checks.find((c) => c.checkId === checkId) ?? null,
        after = later.checks.find((c) => c.checkId === checkId) ?? null;
      return {
        checkId,
        title: describeCheck(checkId).title,
        change: change(before, after),
        findingsChanged: JSON.stringify(before?.findings) !== JSON.stringify(after?.findings),
        earlier: before,
        later: after,
      };
    }),
  };
}

const pageSchema = z.strictObject({
  limit: z.number().int().min(1).max(MAX_HISTORY).default(20),
  before: z.uuid().optional(),
});

/** Operations for the API and CLI. They read results and record requests; none of them runs an assessment. */
export class AssuranceManagement {
  constructor(
    private readonly assessments: Pick<
      AssuranceRepository,
      'list' | 'find' | 'isRemoved' | 'get' | 'history' | 'latestCompleted'
    >,
    private readonly requests: Pick<AssessmentRequestRepository, 'create' | 'get' | 'latest'>,
  ) {}

  listInstances(): Promise<HoneypotInstance[]> {
    return this.assessments.list();
  }
  private async instance(instanceId: string): Promise<HoneypotInstance> {
    const instance = identifierSchema.safeParse(instanceId).success ? await this.assessments.find(instanceId) : null;
    if (!instance) throw new AssuranceError('Instance is not registered', 'not_found');
    return instance;
  }
  /** Records that an assessment is wanted. Only the registered instance ID is taken from the caller. */
  async requestAssessment(instanceId: string): Promise<AssessmentRequest> {
    const instance = await this.instance(instanceId);
    if (await this.assessments.isRemoved(instance.instanceId))
      throw new AssuranceError('This honeypot was removed', 'not_found');
    return this.requests.create(instance.instanceId);
  }
  async getRequest(requestId: string): Promise<AssessmentRequest> {
    const request = z.uuid().safeParse(requestId).success ? await this.requests.get(requestId) : null;
    if (!request) throw new AssuranceError('Assessment request not found', 'not_found');
    return request;
  }
  async getLatestRequest(instanceId: string): Promise<AssessmentRequest | null> {
    return this.requests.latest((await this.instance(instanceId)).instanceId);
  }
  async getReport(assessmentId: string): Promise<AssessmentReport> {
    const assessment = z.uuid().safeParse(assessmentId).success ? await this.assessments.get(assessmentId) : null;
    if (!assessment) throw new AssuranceError('Assessment not found', 'not_found');
    return createReport(assessment, await this.instance(assessment.instanceId));
  }
  /** The most recent completed assessment; null if there is none. */
  async getLatestReport(instanceId: string): Promise<AssessmentReport | null> {
    const id = await this.assessments.latestCompleted((await this.instance(instanceId)).instanceId);
    return id ? this.getReport(id) : null;
  }
  /** Newest first, in every state. Pass the last assessment ID of one page as `before` to get the next. */
  async listHistory(instanceId: string, page: z.input<typeof pageSchema> = {}): Promise<AssessmentSummary[]> {
    const parsed = pageSchema.safeParse(page);
    if (!parsed.success) throw new AssuranceError('Invalid history page');
    return this.assessments.history(
      (await this.instance(instanceId)).instanceId,
      parsed.data.limit,
      parsed.data.before ?? null,
    );
  }
  /** Accepts the two assessments in either order. */
  async compare(firstId: string, secondId: string): Promise<AssessmentComparison> {
    const reports = [await this.getReport(firstId), await this.getReport(secondId)] as const;
    if (reports[0].instanceId !== reports[1].instanceId)
      throw new AssuranceError('Assessments of different instances cannot be compared');
    if (reports.some((r) => r.state !== 'completed'))
      throw new AssuranceError('Only completed assessments can be compared', 'conflict');
    return reports[0].startedAt <= reports[1].startedAt
      ? compareReports(reports[0], reports[1])
      : compareReports(reports[1], reports[0]);
  }
}

/** Plain text for a terminal. Evidence was already sanitized when it was stored. */
export function formatReport(report: AssessmentReport): string {
  const { instance, counts } = report;
  const lines = [
    `Assurance report: ${instance.name} (${instance.instanceId}, ${instance.honeypotType})`,
    `Assessment:       ${report.assessmentId}`,
    `Started:          ${report.startedAt}`,
    `Completed:        ${report.completedAt ?? `no (${report.state})`}`,
    `Overall result:   ${report.overallResult ?? 'none'}`,
    `Checks:           ${CHECK_STATUSES.map((s) => `${counts[s]} ${s}`).join(', ')}`,
    '',
    ...report.notes.map((note) => `Note: ${note}`),
  ];
  for (const status of ['Failed', 'Warning', 'Not Assessed', 'Passed'] as const) {
    for (const check of report.checks.filter((c) => c.status === status)) {
      lines.push('', `[${status}] ${check.title} (${check.checkId})`, `  ${check.explanation}`);
      for (const finding of check.findings) lines.push(`  Finding: ${finding}`);
      for (const [key, value] of Object.entries(check.evidence)) {
        if (key === 'findings' || key === 'reason') continue;
        if (Array.isArray(value) && value.length > 1) lines.push(`  ${key}:`, ...value.map((item) => `    - ${item}`));
        else lines.push(`  ${key}: ${Array.isArray(value) ? (value[0] ?? 'none') : (value ?? 'unknown')}`);
      }
      if (check.recommendation) lines.push(`  Recommendation: ${check.recommendation}`);
    }
  }
  return lines.join('\n');
}
