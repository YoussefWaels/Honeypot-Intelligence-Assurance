import { readFileSync } from 'node:fs';
import pg from 'pg';
import { z } from 'zod';

/** The settings of one database role, for the environment of a program. */
export const databaseEnvironment = <Role extends string>(role: Role) => ({
  DATABASE_HOST: z.string().trim().min(1),
  DATABASE_PORT: z.coerce.number().int().min(1).max(65535).default(5432),
  DATABASE_NAME: z.string().trim().min(1),
  DATABASE_USER: z.literal(role),
  DATABASE_PASSWORD_FILE: z.string().min(1),
});
type DatabaseEnvironment = z.infer<z.ZodObject<ReturnType<typeof databaseEnvironment>>>;
export const connectionOf = (env: DatabaseEnvironment): Omit<DatabaseOptions, 'max'> => ({
  host: env.DATABASE_HOST,
  port: env.DATABASE_PORT,
  database: env.DATABASE_NAME,
  user: env.DATABASE_USER,
  passwordFile: env.DATABASE_PASSWORD_FILE,
});
/** For a command that needs nothing but one connection with the application role. */
export const createCommandPool = (): pg.Pool =>
  createDatabasePool({ ...connectionOf(z.object(databaseEnvironment('hia_app')).parse(process.env)), max: 1 });

export interface DatabaseOptions {
  host: string;
  port: number;
  database: string;
  user: string;
  passwordFile: string;
  max: number;
  /** For each connection. */ settings?: string;
}
export function createDatabasePool(options: DatabaseOptions): pg.Pool {
  const password = readFileSync(options.passwordFile, 'utf8').trim();
  if (!password) throw new Error('Missing database credential');
  const pool = new pg.Pool({
    host: options.host,
    port: options.port,
    database: options.database,
    user: options.user,
    password,
    max: options.max,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
    query_timeout: 10000,
    options: options.settings,
  });
  pool.on('error', () => {});
  return pool;
}
