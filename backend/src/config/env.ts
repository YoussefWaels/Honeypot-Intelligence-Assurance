import { z } from 'zod';
import { ingestionSourcesSchema } from '../modules/ingestion/sources.js';

const sourceRegistryEnvironment = z
  .string()
  .max(64 * 1024)
  .transform((value, context): unknown => {
    try {
      return JSON.parse(value);
    } catch {
      context.addIssue({ code: 'custom', message: 'Invalid source registry JSON' });
      return z.NEVER;
    }
  })
  .pipe(ingestionSourcesSchema);

const environmentSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    HOST: z.string().trim().min(1).default('127.0.0.1'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
    INGESTION_SINK: z.enum(['disabled', 'rabbitmq']).optional(),
    INGESTION_SOURCES: sourceRegistryEnvironment.optional(),
    INGESTION_SOURCES_FILE: z.string().min(1).optional(),
    TLS_CERT_FILE: z.string().min(1).optional(),
    TLS_KEY_FILE: z.string().min(1).optional(),
    INGESTION_LAB_REPORT: z.enum(['enabled']).optional(),
    DATABASE_HOST: z.string().trim().min(1).optional(),
    DATABASE_PORT: z.coerce.number().int().min(1).max(65535).optional(),
    DATABASE_NAME: z.string().trim().min(1).optional(),
    DATABASE_USER: z.string().trim().min(1).optional(),
    DATABASE_PASSWORD_FILE: z.string().min(1).optional(),
    DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(5).optional(),
    RABBITMQ_HOST: z.string().trim().min(1).optional(),
    RABBITMQ_PORT: z.coerce.number().int().min(1).max(65535).optional(),
    RABBITMQ_USER: z.string().min(1).optional(),
    RABBITMQ_VHOST: z.string().min(1).optional(),
    RABBITMQ_PASSWORD_FILE: z.string().min(1).optional(),
  })
  .superRefine((environment, context) => {
    const database = [
      environment.DATABASE_HOST,
      environment.DATABASE_NAME,
      environment.DATABASE_USER,
      environment.DATABASE_PASSWORD_FILE,
    ];
    if (database.some(Boolean) && !database.every(Boolean)) {
      context.addIssue({
        code: 'custom',
        path: ['DATABASE_HOST'],
        message: 'Complete database configuration is required',
      });
    }
    if (environment.DATABASE_USER && environment.DATABASE_USER !== 'hia_app') {
      context.addIssue({
        code: 'custom',
        path: ['DATABASE_USER'],
        message: 'Only the application database role is permitted',
      });
    }
    const tls = Boolean(environment.TLS_CERT_FILE && environment.TLS_KEY_FILE);
    const rabbitSettings = [
      environment.RABBITMQ_HOST,
      environment.RABBITMQ_USER,
      environment.RABBITMQ_VHOST,
      environment.RABBITMQ_PASSWORD_FILE,
    ];
    if ((rabbitSettings.some(Boolean) || environment.RABBITMQ_PORT !== undefined) && !rabbitSettings.every(Boolean)) {
      context.addIssue({
        code: 'custom',
        path: ['RABBITMQ_HOST'],
        message: 'Complete RabbitMQ configuration is required',
      });
    }
    if (Boolean(environment.TLS_CERT_FILE) !== Boolean(environment.TLS_KEY_FILE)) {
      context.addIssue({ code: 'custom', path: ['TLS_CERT_FILE'], message: 'TLS requires a certificate and key' });
    }
    if (environment.INGESTION_SOURCES && environment.INGESTION_SOURCES_FILE) {
      context.addIssue({
        code: 'custom',
        path: ['INGESTION_SOURCES_FILE'],
        message: 'Configure only one source registry',
      });
    }
    if (environment.INGESTION_LAB_REPORT) {
      context.addIssue({
        code: 'custom',
        path: ['INGESTION_LAB_REPORT'],
        message: 'Laboratory report is not available at runtime',
      });
    }
    if (environment.INGESTION_SINK === 'rabbitmq') {
      if (!rabbitSettings.every(Boolean)) {
        context.addIssue({
          code: 'custom',
          path: ['INGESTION_SINK'],
          message: 'RabbitMQ ingestion requires messaging configuration',
        });
      }
      if (!tls && environment.HOST !== '127.0.0.1' && environment.HOST !== '::1') {
        context.addIssue({ code: 'custom', path: ['HOST'], message: 'Remote ingestion requires TLS' });
      }
      if (!environment.INGESTION_SOURCES?.length && !environment.INGESTION_SOURCES_FILE) {
        context.addIssue({
          code: 'custom',
          path: ['INGESTION_SOURCES'],
          message: 'Ingestion requires a source registry',
        });
      }
    }
  });

export function validateEnvironment(environment: NodeJS.ProcessEnv) {
  return environmentSchema.safeParse(environment);
}
