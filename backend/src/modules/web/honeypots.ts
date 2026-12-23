import type { AssessmentReport, AssessmentSummary, AssuranceManagement } from '../assurance/management.js';
import type { HoneypotInstance } from '../assurance/model.js';
import type { HoneypotOperation, HoneypotOperationRepository, RegisteredHoneypot } from '../honeypots/operations.js';

/** An older assessment no longer says whether the honeypot is available. */
export const OUTDATED_AFTER_HOURS = 24;
const AVAILABILITY_CHECKS = ['health.honeypot-container', 'health.expected-services'];

export interface HoneypotStatus {
  status: 'available' | 'unavailable' | 'unknown' | 'stopped';
  /** `operation` means that it follows from a start or stop that was carried out after the latest assessment. */
  statusReason: 'assessed' | 'not_assessed' | 'outdated' | 'never_assessed' | 'operation';
  /** Completion time of the assessment or operation the status comes from. */
  statusAsOf: string | null;
  latestAssessment: Omit<AssessmentSummary, 'instanceId'> | null;
}
export type Honeypot = HoneypotInstance &
  HoneypotStatus & { template: string | null; operation: HoneypotOperation | null };

function assessedStatus(report: AssessmentReport | null, now: number): HoneypotStatus {
  if (!report?.completedAt)
    return { status: 'unknown', statusReason: 'never_assessed', statusAsOf: null, latestAssessment: null };
  const { assessmentId, startedAt, completedAt, state, overallResult, counts } = report;
  const latest = {
    statusAsOf: completedAt,
    latestAssessment: { assessmentId, startedAt, completedAt, state, overallResult, counts },
  };
  if (now - Date.parse(completedAt) > OUTDATED_AFTER_HOURS * 3_600_000)
    return { status: 'unknown', statusReason: 'outdated', ...latest };
  const results = AVAILABILITY_CHECKS.map(
    (id) => report.checks.find((check) => check.checkId === id)?.status ?? 'Not Assessed',
  );
  if (results.includes('Failed')) return { status: 'unavailable', statusReason: 'assessed', ...latest };
  return results.includes('Not Assessed')
    ? { status: 'unknown', statusReason: 'not_assessed', ...latest }
    : { status: 'available', statusReason: 'assessed', ...latest };
}
/** The last operation is the last one that was carried out. A start counts only once the honeypot answers, so it shows that it was available then. */
export function honeypotStatus(
  report: AssessmentReport | null,
  now: number,
  last: HoneypotOperation | null = null,
): HoneypotStatus {
  const assessed = assessedStatus(report, now),
    finished = last?.finishedAt;
  if (!last || !finished) return assessed;
  const newer = assessed.statusAsOf !== null && Date.parse(assessed.statusAsOf) > Date.parse(finished),
    { latestAssessment } = assessed;
  if (last.action === 'stop')
    return newer && assessed.status === 'available'
      ? assessed
      : { status: 'stopped', statusReason: 'operation', statusAsOf: finished, latestAssessment };
  if (newer) return assessed;
  return now - Date.parse(finished) > OUTDATED_AFTER_HOURS * 3_600_000
    ? { status: 'unknown', statusReason: 'outdated', statusAsOf: finished, latestAssessment }
    : { status: 'available', statusReason: 'operation', statusAsOf: finished, latestAssessment };
}

type Assurance = Pick<AssuranceManagement, 'listInstances' | 'getLatestReport'>;
export async function listHoneypots(
  assurance: Assurance,
  registered: readonly RegisteredHoneypot[],
  now: number,
): Promise<Honeypot[]> {
  const honeypots: Honeypot[] = [],
    known = new Map(registered.map((honeypot) => [honeypot.instanceId, honeypot]));
  for (const instance of await assurance.listInstances()) {
    const { template = null, last = null, latest = null } = known.get(instance.instanceId) ?? {};
    honeypots.push({
      ...instance,
      template,
      operation: latest,
      ...honeypotStatus(await assurance.getLatestReport(instance.instanceId), now, last),
    });
  }
  return honeypots;
}
export type HoneypotOperations = Pick<HoneypotOperationRepository, 'list' | 'registered' | 'create' | 'request'>;
