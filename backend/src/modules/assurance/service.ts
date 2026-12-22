import { z } from 'zod';
import { checkTimeout, currentChecks, runCheck, validateChecks, type AssuranceCheck } from './checks.js';
import { AssuranceError, identifierSchema, overallResult, type Assessment, type CheckStatus, type HoneypotInstance } from './model.js';
import type { AssuranceRepository } from './repository.js';

// Allowance for recording results on top of the checks' own time limits.
const RECORDING_MARGIN_MS = 60_000;

export class AssuranceService {
  constructor(private readonly repository: Pick<AssuranceRepository, 'list' | 'find' | 'start' | 'record' | 'complete' | 'interrupt' | 'get'>,
    private readonly checks: readonly AssuranceCheck[] = currentChecks) { validateChecks(checks); }

  listInstances(): Promise<HoneypotInstance[]> { return this.repository.list(); }

  async getAssessment(assessmentId: string): Promise<Assessment> {
    const assessment = z.uuid().safeParse(assessmentId).success ? await this.repository.get(assessmentId) : null;
    if (!assessment) throw new AssuranceError('Assessment not found');
    return assessment;
  }

  /** Runs every check in order. Aborting the signal leaves the assessment interrupted, without an overall result. */
  async assess(instanceId: string, stop?: AbortSignal): Promise<Assessment> {
    const instance = identifierSchema.safeParse(instanceId).success ? await this.repository.find(instanceId) : null;
    if (!instance) throw new AssuranceError('Instance is not registered');
    const id = await this.repository.start(instance.instanceId,
      this.checks.reduce((total, check) => total + checkTimeout(check), RECORDING_MARGIN_MS));
    let completed = false;
    try {
      const statuses: CheckStatus[] = [];
      for (const check of this.checks) {
        const result = await runCheck(check, instance, stop);
        if (!result) break;
        await this.repository.record(id, result);
        statuses.push(result.status);
      }
      if (!stop?.aborted && statuses.length === this.checks.length) {
        completed = await this.repository.complete(id, overallResult(statuses), statuses.length);
      }
    } finally {
      // If this write also fails, the assessment is still reported as interrupted once it expires.
      if (!completed) await this.repository.interrupt(id).catch(() => {});
    }
    return this.getAssessment(id);
  }
}
