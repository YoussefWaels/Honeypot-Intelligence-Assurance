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
  INGESTION_SOURCES_FILE: z.string().min(1).optional(),
  TLS_CERT_FILE: z.string().min(1).optional(),
  TLS_KEY_FILE: z.string().min(1).optional(),
  INGESTION_LAB_REPORT: z.enum(['enabled']).optional(),
  RABBITMQ_HOST: z.string().trim().min(1).optional(),
  RABBITMQ_PORT: z.coerce.number().int().min(1).max(65535).optional(),
  RABBITMQ_USER: z.string().min(1).optional(),
  RABBITMQ_VHOST: z.string().min(1).optional(),
  RABBITMQ_PASSWORD_FILE: z.string().min(1).optional(),
}).superRefine((environment, context) => {
  const tls = Boolean(environment.TLS_CERT_FILE && environment.TLS_KEY_FILE);
  const rabbitSettings = [environment.RABBITMQ_HOST, environment.RABBITMQ_USER,
    environment.RABBITMQ_VHOST, environment.RABBITMQ_PASSWORD_FILE];
  if ((rabbitSettings.some(Boolean) || environment.RABBITMQ_PORT !== undefined) && !rabbitSettings.every(Boolean)) {
    context.addIssue({ code: 'custom', path: ['RABBITMQ_HOST'], message: 'Complete RabbitMQ configuration is required' });
  }
  if (Boolean(environment.TLS_CERT_FILE) !== Boolean(environment.TLS_KEY_FILE)) {
    context.addIssue({ code: 'custom', path: ['TLS_CERT_FILE'], message: 'TLS requires a certificate and key' });
  }
  if (environment.INGESTION_SOURCES && environment.INGESTION_SOURCES_FILE) {
    context.addIssue({ code: 'custom', path: ['INGESTION_SOURCES_FILE'], message: 'Configure only one source registry' });
  }
  if (environment.INGESTION_LAB_REPORT && (!tls || environment.INGESTION_SINK !== 'laboratory')) {
    context.addIssue({ code: 'custom', path: ['INGESTION_LAB_REPORT'], message: 'Laboratory report requires TLS and the laboratory sink' });
  }
  if (environment.INGESTION_SINK === 'laboratory') {
    if (environment.NODE_ENV === 'production') {
      context.addIssue({ code: 'custom', path: ['INGESTION_SINK'], message: 'Laboratory sink is disabled in production' });
    }
    if (!tls && environment.HOST !== '127.0.0.1' && environment.HOST !== '::1') {
      context.addIssue({ code: 'custom', path: ['HOST'], message: 'Laboratory HTTP ingestion requires a loopback listener' });
    }
    if (!environment.INGESTION_SOURCES?.length && !environment.INGESTION_SOURCES_FILE) {
      context.addIssue({ code: 'custom', path: ['INGESTION_SOURCES'], message: 'Laboratory ingestion requires a source registry' });
    }
  }
});

export function validateEnvironment(environment: NodeJS.ProcessEnv) {
  return environmentSchema.safeParse(environment);
}
