import { z } from 'zod';
import { createCommandPool } from '../database/pool.js';
import { HoneypotError, HoneypotOperationRepository } from './operations.js';

const USAGE =
  'Used by infrastructure/honeypots/manage.py: cli.js list | claim | finish <operation-id> [failure-reason]';

/** Runs with the worker's restricted role. It changes only records; the containers are changed on the Docker host. */
async function main(): Promise<number> {
  const [command, id, reason] = process.argv.slice(2),
    size = process.argv.length - 2;
  if (!(
    (['list', 'claim'].includes(command ?? '') && size === 1) ||
    (command === 'finish' &&
      z.uuid().safeParse(id).success &&
      (size === 2 || (size === 3 && /^[a-z_]{3,40}$/.test(reason!))))
  )) {
    console.error(USAGE);
    return 2;
  }
  const pool = createCommandPool();
  try {
    const operations = new HoneypotOperationRepository(pool);
    if (command === 'claim') console.log(JSON.stringify(await operations.claim()));
    else if (command === 'finish') await operations.finish(id!, reason ?? null);
    // Whether each one should be running, which its containers cannot say after the laptop was shut down.
    else
      console.log(
        JSON.stringify(
          (await operations.registered()).map(({ instanceId, name, template, removedAt, last }) => ({
            instanceId,
            name,
            template,
            removed: removedAt !== null,
            stopped: last?.action === 'stop',
          })),
        ),
      );
    return 0;
  } finally {
    await pool.end();
  }
}
main().then(
  (code) => {
    process.exit(code);
  },
  (error: unknown) => {
    console.error(error instanceof HoneypotError ? `Refused: ${error.code}` : 'Honeypot command failed.');
    process.exit(1);
  },
);
