import { isIP } from 'node:net';
import { z } from 'zod';

/** An error whose message is fixed text and safe to show to an operator. */
export class AssuranceError extends Error {
  constructor(
    message: string,
    readonly kind: 'not_found' | 'invalid' | 'conflict' = 'invalid',
  ) {
    super(message);
  }
}

// Same form as the authenticated ingestion source ID.
export const identifierSchema = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/);
const serviceSchema = z.strictObject({
  name: z.string().regex(/^[a-z][a-z0-9-]{0,31}$/),
  protocol: z.enum(['tcp', 'udp']),
  port: z.number().int().min(1).max(65535),
});
/** Strict fields with narrow formats leave no place for credentials, URLs or free-form settings. */
export const instanceSchema = z.strictObject({
  instanceId: identifierSchema,
  name: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,99}$/),
  honeypotType: z.enum(['cowrie', 'opencanary']),
  managementMode: z.enum(['managed', 'external']),
  sourceId: identifierSchema,
  connection: z.strictObject({
    host: z.string().refine((host) => isIP(host) !== 0 || /^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/.test(host)),
    network: identifierSchema.nullable(),
  }),
  expectedServices: z
    .array(serviceSchema)
    .min(1)
    .max(20)
    .refine(
      (services) =>
        new Set(services.map((s) => s.name)).size === services.length &&
        new Set(services.map((s) => `${s.protocol}/${s.port}`)).size === services.length,
      'Duplicate service',
    ),
});
export type HoneypotInstance = z.infer<typeof instanceSchema>;

export const CHECK_STATUSES = ['Passed', 'Failed', 'Warning', 'Not Assessed'] as const;
export type CheckStatus = (typeof CHECK_STATUSES)[number];
export const CHECK_CATEGORIES = ['health', 'configuration', 'network', 'pipeline'] as const;
export type CheckCategory = (typeof CHECK_CATEGORIES)[number];
export type Evidence = Record<string, string | number | boolean | null | string[]>;

export interface CheckResult {
  checkId: string;
  category: CheckCategory;
  status: CheckStatus;
  startedAt: string;
  endedAt: string;
  evidence: Evidence;
  recommendation: string | null;
}
export interface Assessment {
  assessmentId: string;
  instanceId: string;
  startedAt: string;
  completedAt: string | null;
  state: 'running' | 'completed' | 'interrupted';
  /** Null unless the assessment completed. */
  overallResult: CheckStatus | null;
  checks: CheckResult[];
}

/** The most serious finding wins, and anything unassessed prevents an overall pass. */
export function overallResult(statuses: readonly CheckStatus[]): CheckStatus {
  for (const status of ['Failed', 'Warning', 'Not Assessed'] as const) if (statuses.includes(status)) return status;
  return statuses.length ? 'Passed' : 'Not Assessed';
}
