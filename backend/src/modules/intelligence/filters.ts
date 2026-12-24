import { isIP } from 'node:net';
import { z } from 'zod';
import { eventCategories } from '../normalization/model.js';

const timestamp = z.iso.datetime({ offset: true });
const names = z.array(z.string().trim().min(1)).min(1).max(100).optional();
export const analysisFilterSchema = z
  .strictObject({
    scope: z.enum(['all', 'exclude-known-test']),
    from: timestamp.optional(),
    to: timestamp.optional(),
    sourceIps: z
      .array(z.string().refine((s) => isIP(s) !== 0))
      .min(1)
      .max(100)
      .optional(),
    instanceIds: names,
    honeypotTypes: names,
    categories: z.array(z.enum(eventCategories)).min(1).max(100).optional(),
    services: names,
  })
  .refine((v) => !v.from || !v.to || Date.parse(v.from) < Date.parse(v.to), 'from must precede to');
export type AnalysisFilter = z.infer<typeof analysisFilterSchema>;
