import { z } from 'zod';
import { checkTimeout, runCheck, validateChecks, type AssuranceCheck } from './checks.js';
import {
  AssuranceError,
  identifierSchema,
  overallResult,
  type Assessment,
  type CheckStatus,
  type HoneypotInstance,
} from './model.js';
import type { AssuranceRepository } from './repository.js';

// Allowance for recording results on top of the checks' own time limits.
const RECORDING_MARGIN_MS = 60_000;
/** Time for the host-side command to collect its input between begin and run. */
export const COLLECTION_MS = 300_000;

export class AssuranceService {
  constructor(
    private readonly repository: Pick<
      AssuranceRepository,
      'find' | 'isRemoved' | 'start' | 'record' | 'complete' | 'interrupt' | 'get'
    >,
    private readonly checks: readonly AssuranceCheck[],
  ) {
    validateChecks(checks);
  }

  async getAssessment(assessmentId: string): Promise<Assessment> {
    const assessment = z.uuid().safeParse(assessmentId).success ? await this.repository.get(assessmentId) : null;
    if (!assessment) throw new AssuranceError('Assessment not found');
    return assessment;
  }

  /** Creates the assessment first when its ID is needed to label test activity. */
  async begin(instanceId: string, collectionMs = 0): Promise<{ assessmentId: string; instance: HoneypotInstance }> {
    const instance = identifierSchema.safeParse(instanceId).success ? await this.repository.find(instanceId) : null;
    if (!instance) throw new AssuranceError('Instance is not registered');
    if (await this.repository.isRemoved(instanceId)) throw new AssuranceError('This honeypot was removed');
    return { instance, assessmentId: await this.repository.start(instance.instanceId, this.maximumMs(collectionMs)) };
  }
  /** The longest an assessment can take before it counts as interrupted. */
  maximumMs(collectionMs = 0): number {
    return this.checks.reduce((total, check) => total + checkTimeout(check), RECORDING_MARGIN_MS + collectionMs);
  }

  /** Resumes an assessment created by begin. */
  async run(assessmentId: string, stop?: AbortSignal): Promise<Assessment> {
    const assessment = await this.getAssessment(assessmentId);
    const instance = await this.repository.find(assessment.instanceId);
    if (!instance || assessment.state !== 'running' || assessment.checks.length)
      throw new AssuranceError('Assessment is not waiting to run');
    return this.execute(assessment.assessmentId, instance, stop);
  }

  async assess(instanceId: string, stop?: AbortSignal): Promise<Assessment> {
    const { assessmentId, instance } = await this.begin(instanceId);
    return this.execute(assessmentId, instance, stop);
  }

  /** Runs every check in order. Aborting the signal leaves the assessment interrupted, without an overall result. */
  private async execute(id: string, instance: HoneypotInstance, stop?: AbortSignal): Promise<Assessment> {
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
