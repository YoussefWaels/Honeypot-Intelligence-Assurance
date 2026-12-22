import { readFileSync } from 'node:fs';
import pg from 'pg';

export interface DatabaseOptions { host: string; port: number; database: string; user: string; passwordFile: string; max: number; /** For each connection. */ settings?: string }
export function createDatabasePool(options: DatabaseOptions): pg.Pool {
  const password = readFileSync(options.passwordFile, 'utf8').trim();
  if (!password) throw new Error('Missing database credential');
  const pool = new pg.Pool({ host: options.host, port: options.port, database: options.database,
    user: options.user, password, max: options.max, connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000, query_timeout: 10000, options: options.settings });
  pool.on('error', () => {});
  return pool;
}
