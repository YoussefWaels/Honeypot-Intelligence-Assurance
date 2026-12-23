import { z } from 'zod';
import { createDatabasePool } from '../database/pool.js';
import { HoneypotError, HoneypotOperationRepository } from './operations.js';

const USAGE = 'Used by infrastructure/honeypots/manage.py: cli.js list | claim | finish <operation-id> [failure-reason]';

/** Runs with the worker's restricted role. It changes only records; the containers are changed on the Docker host. */
async function main(): Promise<number> {
  const [command, id, reason] = process.argv.slice(2), size = process.argv.length - 2;
  if (!((['list', 'claim'].includes(command ?? '') && size === 1) || (command === 'finish' && z.uuid().safeParse(id).success && (size === 2 || (size === 3 && /^[a-z_]{3,40}$/.test(reason!)))))) {
    console.error(USAGE);
    return 2;
  }
  const config = z.object({ DATABASE_HOST: z.string().min(1), DATABASE_NAME: z.string().min(1), DATABASE_USER: z.literal('hia_app'), DATABASE_PASSWORD_FILE: z.string().min(1),
    DATABASE_PORT: z.coerce.number().int().min(1).max(65535).default(5432) }).parse(process.env);
  const pool = createDatabasePool({ host: config.DATABASE_HOST, port: config.DATABASE_PORT, database: config.DATABASE_NAME, user: config.DATABASE_USER, passwordFile: config.DATABASE_PASSWORD_FILE, max: 1 });
  try {
    const operations = new HoneypotOperationRepository(pool);
    if (command === 'claim') console.log(JSON.stringify(await operations.claim()));
    else if (command === 'finish') await operations.finish(id!, reason ?? null);
    // Whether each one should be running, which its containers cannot say after the laptop was shut down.
    else console.log(JSON.stringify((await operations.registered()).map(({ instanceId, name, template, removedAt, last }) => ({ instanceId, name, template, removed: removedAt !== null, stopped: last?.action === 'stop' }))));
    return 0;
  } finally { await pool.end(); }
}
main().then((code) => { process.exit(code); }, (error: unknown) => {
  console.error(error instanceof HoneypotError ? `Refused: ${error.code}` : 'Honeypot command failed.');
  process.exit(1);
});
