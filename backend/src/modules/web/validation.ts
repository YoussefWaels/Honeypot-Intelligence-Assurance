import { isIP } from 'node:net';
import { z } from 'zod';
import type { AnalysisFilter } from '../intelligence/filters.js';
import { SEVERITIES } from '../intelligence/alerts.js';
import { HONEYPOT_ACTIONS } from '../honeypots/operations.js';
import { TEMPLATES } from '../honeypots/templates.js';
import { KEEP_DAYS } from '../retention/repository.js';
import { ruleByKey } from '../intelligence/rules.js';
import type { Position } from '../intelligence/events.js';
import { eventCategories } from '../normalization/model.js';

/** An error with a fixed code that is safe to return. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly fields?: string[],
  ) {
    super(code);
  }
}
/** Names the invalid fields, but never repeats their values. */
export function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (result.success) return result.data;
  const fields = result.error.issues.flatMap((issue) =>
    issue.code === 'unrecognized_keys' ? ['(unknown field)'] : [String(issue.path[0] ?? '(body)')],
  );
  throw new ApiError(400, 'invalid_request', [...new Set(fields)]);
}

const timestamp = z.iso.datetime({ offset: true }).refine((value) => Date.parse(value) >= 0, 'Too early');
const text = z
  .string()
  .min(1)
  .max(200)
  .refine((value) => !value.includes('\0'));
/** A repeated query parameter means any of its values. */
const many = <T>(item: z.ZodType<T>) =>
  z
    .union([z.array(z.unknown()), z.string().transform((value): unknown[] => [value])])
    .pipe(z.array(item).min(1).max(20))
    .optional();
const flag = z
  .enum(['true', 'false'])
  .default('false')
  .transform((value) => value === 'true');
const whole = (minimum: number, maximum: number, fallback: number) =>
  z
    .string()
    .regex(/^\d{1,6}$/)
    .transform(Number)
    .pipe(z.number().min(minimum).max(maximum))
    .default(fallback);
const ip = z.string().refine((value) => isIP(value) !== 0 && !value.includes('%'));

const cursor = z
  .string()
  .max(120)
  .transform((value, context): Position => {
    const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z)_([0-9a-f-]{36})$/.exec(
      Buffer.from(value, 'base64url').toString('latin1'),
    );
    if (match && timestamp.safeParse(match[1]).success && z.uuid().safeParse(match[2]).success)
      return { time: match[1]!, id: match[2]! };
    context.addIssue({ code: 'custom', message: 'Invalid cursor' });
    return z.NEVER;
  })
  .optional();
export const encodeCursor = (position: Position | null): string | null =>
  position && Buffer.from(`${position.time}_${position.id}`).toString('base64url');

const range = { from: timestamp.optional(), to: timestamp.optional() };
const ordered = (value: { from?: string; to?: string }): boolean =>
  !value.from || !value.to || Date.parse(value.from) < Date.parse(value.to);
const RANGE = { path: ['from'], message: 'from must precede to' };
const limit = whole(1, 100, 50);

export const idSchema = z.uuid();
export const emptyQuery = z.strictObject({});
/** An IANA name. The database refuses one that it does not know. */
const timeZone = z
  .string()
  .max(64)
  .regex(/^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+){0,2}$/)
  .default('UTC');
export const weekQuery = z.strictObject({ timeZone, includeTestActivity: flag });
export const MAX_REPORT_MS = 366 * 86_400_000;
export const reportQuery = z
  .strictObject({ from: timestamp, to: timestamp.optional(), includeTestActivity: flag })
  .refine(ordered, RANGE);
export const overviewQuery = z.strictObject({ ...range, timeZone, includeTestActivity: flag }).refine(ordered, RANGE);
/** One set of filters for the list, its activity and the export, so all of them select the same events. */
const eventFilters = {
  ...range,
  sourceIp: many(ip),
  instanceId: many(text),
  eventType: many(text),
  service: many(text),
  category: many(z.enum(eventCategories)),
  relatedTo: z.uuid().optional(),
  relation: z.enum(['source', 'session']).optional(),
};
const paired = (value: { relatedTo?: string; relation?: string }): boolean =>
  (value.relatedTo === undefined) === (value.relation === undefined);
const PAIR = { path: ['relation'], message: 'relatedTo and relation belong together' };
const order = z.enum(['newest', 'oldest']).default('newest');
export const eventsQuery = z
  .strictObject({ ...eventFilters, includeTestActivity: flag, order, limit, cursor })
  .refine(ordered, RANGE)
  .refine(paired, PAIR);
export const eventActivityQuery = z
  .strictObject({ ...eventFilters, includeTestActivity: flag, timeZone })
  .refine(ordered, RANGE)
  .refine(paired, PAIR);
/** A body, so that captured values stay out of addresses. */
export const exportBody = z
  .strictObject({ ...eventFilters, includeTestActivity: z.boolean().default(false), order })
  .refine(ordered, RANGE)
  .refine(paired, PAIR);
export const alertsQuery = z
  .strictObject({
    ...range,
    sourceIp: many(ip),
    instanceId: many(text),
    severity: many(z.enum(SEVERITIES)),
    rule: many(text.refine((value) => ruleByKey(value) !== undefined)),
    includeTestActivity: flag,
    limit,
    cursor,
  })
  .refine(ordered, RANGE);
export const sourceActivityQuery = z
  .strictObject({ ...range, sourceIp: ip, includeTestActivity: flag })
  .refine(ordered, RANGE);
const MAX_CORRELATION_MS = 31 * 86_400_000;
const windowSeconds = whole(1, 86_400, 3600);
export const correlationsQuery = z
  .strictObject({
    from: timestamp,
    to: timestamp,
    sourceIp: many(ip),
    instanceId: many(text),
    service: many(text),
    windowSeconds,
    includeTestActivity: flag,
    limit,
    offset: whole(0, 5000, 0),
  })
  .refine((value) => ordered(value) && Date.parse(value.to) - Date.parse(value.from) <= MAX_CORRELATION_MS, RANGE);
export const alertCorrelationsQuery = z.strictObject({
  windowSeconds,
  includeTestActivity: flag,
  limit,
  offset: whole(0, 5000, 0),
});
export const historyQuery = z.strictObject({ limit: whole(1, 100, 20), before: z.uuid().optional() });
export const comparisonQuery = z.strictObject({ first: z.uuid(), second: z.uuid() });
// The size limit only bounds the work; it does not reveal the password rules.
export const signInBody = z.strictObject({
  username: z.string().min(1).max(128),
  password: z.string().min(1).max(1024),
});
/** The limits of the values depend on the rule, which checks them. */
export const ruleSettingsBody = z.strictObject({
  baseRevisionId: z.uuid(),
  enabled: z.boolean(),
  threshold: z.number(),
  windowSeconds: z.number(),
});

/** The template decides everything else about the honeypot. */
export const newHoneypotBody = z.strictObject({
  template: z.enum(TEMPLATES.map(({ key }) => key)),
  name: z
    .string()
    .trim()
    .regex(/^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,59}$/),
});
export const honeypotActionBody = z.strictObject({ action: z.enum(HONEYPOT_ACTIONS) });
export const retentionBody = z.strictObject({ baseRevisionId: z.uuid(), keepDays: z.literal(KEEP_DAYS).nullable() });

type FilterQuery = {
  from?: string;
  to?: string;
  sourceIp?: string[];
  instanceId?: string[];
  service?: string[];
  category?: AnalysisFilter['categories'];
  includeTestActivity: boolean;
};
/** Operational data unless test activity is requested. */
export function toFilter(query: FilterQuery): AnalysisFilter {
  return {
    scope: query.includeTestActivity ? 'all' : 'exclude-known-test',
    from: query.from,
    to: query.to,
    sourceIps: query.sourceIp,
    instanceIds: query.instanceId,
    services: query.service,
    categories: query.category,
  };
}
