import type { AssessmentReport, AssessmentSummary, AssuranceManagement } from '../assurance/management.js';
import type { HoneypotInstance } from '../assurance/model.js';

/** An older assessment no longer says whether the honeypot is available. */
export const OUTDATED_AFTER_HOURS = 24;
const AVAILABILITY_CHECKS = ['health.honeypot-container', 'health.expected-services'];

export interface HoneypotStatus {
  status: 'available' | 'unavailable' | 'unknown';
  statusReason: 'assessed' | 'not_assessed' | 'outdated' | 'never_assessed';
  /** Completion time of the assessment the status comes from. */
  statusAsOf: string | null;
  latestAssessment: Omit<AssessmentSummary, 'instanceId'> | null;
}
export type Honeypot = HoneypotInstance & HoneypotStatus;

export function honeypotStatus(report: AssessmentReport | null, now: number): HoneypotStatus {
  if (!report?.completedAt) return { status: 'unknown', statusReason: 'never_assessed', statusAsOf: null, latestAssessment: null };
  const { assessmentId, startedAt, completedAt, state, overallResult, counts } = report;
  const latest = { statusAsOf: completedAt, latestAssessment: { assessmentId, startedAt, completedAt, state, overallResult, counts } };
  if (now - Date.parse(completedAt) > OUTDATED_AFTER_HOURS * 3_600_000) return { status: 'unknown', statusReason: 'outdated', ...latest };
  const results = AVAILABILITY_CHECKS.map((id) => report.checks.find((check) => check.checkId === id)?.status ?? 'Not Assessed');
  if (results.includes('Failed')) return { status: 'unavailable', statusReason: 'assessed', ...latest };
  return results.includes('Not Assessed') ? { status: 'unknown', statusReason: 'not_assessed', ...latest } : { status: 'available', statusReason: 'assessed', ...latest };
}

export async function listHoneypots(assurance: Pick<AssuranceManagement, 'listInstances' | 'getLatestReport'>, now: number): Promise<Honeypot[]> {
  const honeypots: Honeypot[] = [];
  for (const instance of await assurance.listInstances()) honeypots.push({ ...instance, ...honeypotStatus(await assurance.getLatestReport(instance.instanceId), now) });
  return honeypots;
}
