import { z } from 'zod';
import { ingestionSourcesSchema } from '../modules/ingestion/sources.js';

const sourceRegistryEnvironment = z.string().max(64 * 1024).transform((value, context): unknown => {
  try {
    return JSON.parse(value);
  } catch {
    context.addIssue({ code: 'custom', message: 'Invalid source registry JSON' });
    return z.NEVER;
  }
}).pipe(ingestionSourcesSchema);

const environmentSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().trim().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  INGESTION_SINK: z.enum(['disabled', 'laboratory']).optional(),
  INGESTION_SOURCES: sourceRegistryEnvironment.optional(),
}).superRefine((environment, context) => {
  if (environment.INGESTION_SINK === 'laboratory') {
    if (environment.NODE_ENV === 'production') {
      context.addIssue({ code: 'custom', path: ['INGESTION_SINK'], message: 'Laboratory sink is disabled in production' });
    }
    if (environment.HOST !== '127.0.0.1' && environment.HOST !== '::1') {
      context.addIssue({ code: 'custom', path: ['HOST'], message: 'Laboratory ingestion requires a loopback listener' });
    }
    if (!environment.INGESTION_SOURCES?.length) {
      context.addIssue({ code: 'custom', path: ['INGESTION_SOURCES'], message: 'Laboratory ingestion requires a source registry' });
    }
  }
});

export function validateEnvironment(environment: NodeJS.ProcessEnv) {
  return environmentSchema.safeParse(environment);
}
