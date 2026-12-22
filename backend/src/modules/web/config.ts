import { z } from 'zod';

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);
/** Exact origins of pages that may use the API. Plain HTTP is accepted only for this computer. */
const originsSchema = z.string().max(1000).transform((value) => value.split(',').map((origin) => origin.trim())).pipe(z.array(z.string().refine((origin) => {
  if (!URL.canParse(origin)) return false;
  const url = new URL(origin);
  return url.origin === origin && (url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK.has(url.hostname)));
}, 'Invalid origin')).min(1).max(5));

export const webConfigSchema = z.object({
  HOST: z.string().trim().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3100),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  WEB_ORIGINS: originsSchema.default(['http://127.0.0.1:3100', 'http://localhost:3100']),
  DATABASE_HOST: z.string().trim().min(1), DATABASE_PORT: z.coerce.number().int().min(1).max(65535).default(5432),
  DATABASE_NAME: z.string().trim().min(1), DATABASE_USER: z.literal('hia_web'), DATABASE_PASSWORD_FILE: z.string().min(1),
  /** Directory of the built frontend. */
  WEB_PAGES_DIRECTORY: z.string().min(1).optional(),
});
