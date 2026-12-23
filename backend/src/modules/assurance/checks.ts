import { z } from 'zod';
import {
  CHECK_CATEGORIES,
  CHECK_STATUSES,
  type CheckCategory,
  type CheckResult,
  type Evidence,
  type HoneypotInstance,
} from './model.js';

export const DEFAULT_CHECK_TIMEOUT_MS = 10_000;
const MAX_CHECK_TIMEOUT_MS = 300_000;

export interface CheckOutcome {
  status: CheckResult['status'];
  evidence: Evidence;
  recommendation?: string;
}
/**
 * Every assurance check implements this. Return Not Assessed when the check cannot run; throwing has the same effect.
 * Stop work when the signal aborts. Never put credentials or captured content in evidence.
 */
export interface AssuranceCheck {
  readonly id: string;
  readonly category: CheckCategory;
  readonly timeoutMs?: number;
  run(context: { readonly instance: HoneypotInstance; readonly signal: AbortSignal }): Promise<CheckOutcome>;
}

export type Finding = [severity: 'Failed' | 'Warning', finding: string, recommendation: string];
/** Any finding prevents a pass; every finding is kept in the evidence. */
export function judge(evidence: Evidence, findings: Finding[]): CheckOutcome {
  if (!findings.length) return { status: 'Passed', evidence };
  return {
    status: findings.some(([severity]) => severity === 'Failed') ? 'Failed' : 'Warning',
    evidence: {
      ...evidence,
      findings: findings.slice(0, 50).map(([severity, finding]) => `${severity}: ${finding}`.slice(0, 1000)),
    },
    recommendation: [...new Set(findings.map(([, , recommendation]) => recommendation))].join(' ').slice(0, 1000),
  };
}
export const notAssessed = (reason: string, recommendation: string): CheckOutcome => ({
  status: 'Not Assessed',
  evidence: { reason },
  recommendation,
});
export const RERUN = 'Run infrastructure/assurance/assess.py again to collect current data.';

const text = z.string().max(1000);
const outcomeSchema = z
  .strictObject({
    status: z.enum(CHECK_STATUSES),
    evidence: z
      .record(
        z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/),
        z.union([text, z.number(), z.boolean(), z.null(), z.array(text).max(50)]),
      )
      .refine((evidence) => Object.keys(evidence).length <= 50),
    recommendation: text.optional(),
  })
  .refine(
    (outcome) => outcome.status !== 'Passed' || Object.keys(outcome.evidence).length > 0,
    'A pass requires evidence',
  );

const REDACTED = '[redacted]';
const secretKey = /pass(word|wd|phrase)|secret|token|credential|authorization|cookie|(api|private)_?key/i;
const secretValue =
  /-----BEGIN |:\/\/[^/\s]*@|\b(basic|bearer)\s+[a-z0-9+/=._-]{8,}|\b(password|passwd|secret|token)\s*[=:]/i;
/** A safety net for mistakes in checks, not permission to pass secrets through. */
function clean(value: string): string {
  return secretValue.test(value) ? REDACTED : value.replaceAll('\0', '\ufffd').toWellFormed();
}
function cleanEvidence(evidence: Evidence): Evidence {
  return Object.fromEntries(
    Object.entries(evidence).map(([key, value]) => {
      if (typeof value !== 'string' && !Array.isArray(value)) return [key, value];
      if (secretKey.test(key)) return [key, REDACTED];
      return [key, Array.isArray(value) ? value.map(clean) : clean(value)];
    }),
  );
}

export function checkTimeout(check: AssuranceCheck): number {
  return check.timeoutMs ?? DEFAULT_CHECK_TIMEOUT_MS;
}
export function validateChecks(checks: readonly AssuranceCheck[]): void {
  const ids = new Set<string>();
  for (const check of checks) {
    const timeout = checkTimeout(check);
    if (
      !/^[a-z][a-z0-9.-]{0,99}$/.test(check.id) ||
      ids.has(check.id) ||
      !CHECK_CATEGORIES.includes(check.category) ||
      !Number.isInteger(timeout) ||
      timeout < 1 ||
      timeout > MAX_CHECK_TIMEOUT_MS
    )
      throw new Error('Invalid check definition');
    ids.add(check.id);
  }
}

/** Always resolves to a recordable result, or undefined if the whole assessment was stopped during the check. */
export async function runCheck(
  check: AssuranceCheck,
  instance: HoneypotInstance,
  stop?: AbortSignal,
): Promise<CheckResult | undefined> {
  const startedAt = new Date();
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let onStop: (() => void) | undefined;
  const ended = new Promise<'timeout' | 'stopped'>((resolve) => {
    timer = setTimeout(() => resolve('timeout'), checkTimeout(check));
    onStop = () => resolve('stopped');
    stop?.addEventListener('abort', onStop, { once: true });
    if (stop?.aborted) onStop();
  });
  // Only fixed reasons are recorded: an error message could contain connection details or captured data.
  let outcome: CheckOutcome;
  try {
    const value = await Promise.race([
      Promise.resolve().then(() => check.run({ instance: structuredClone(instance), signal: controller.signal })),
      ended,
    ]);
    if (value === 'stopped') return undefined;
    if (value === 'timeout')
      outcome = notAssessed(
        'timeout',
        'The check did not finish in time. Confirm the instance is responsive and run the assessment again.',
      );
    else {
      const parsed = outcomeSchema.safeParse(value);
      outcome = parsed.success
        ? (parsed.data as CheckOutcome)
        : notAssessed(
            'invalid_result',
            'The check returned an unusable result. Correct the check before relying on it.',
          );
    }
  } catch {
    outcome = notAssessed('check_error', 'The check failed to run. Correct the cause and run the assessment again.');
  } finally {
    clearTimeout(timer);
    if (onStop) stop?.removeEventListener('abort', onStop);
    controller.abort();
  }
  return {
    checkId: check.id,
    category: check.category,
    status: outcome.status,
    startedAt: startedAt.toISOString(),
    // The system clock can be adjusted while a check runs.
    endedAt: new Date(Math.max(Date.now(), startedAt.getTime())).toISOString(),
    evidence: cleanEvidence(outcome.evidence),
    recommendation: outcome.recommendation === undefined ? null : clean(outcome.recommendation),
  };
}
