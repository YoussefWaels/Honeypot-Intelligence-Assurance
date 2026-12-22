import { z } from 'zod';
import { createDatabasePool } from '../database/pool.js';
import { labInstances } from './lab.js';
import { AssuranceError } from './model.js';
import { AssuranceRepository } from './repository.js';
import { AssuranceService } from './service.js';

const USAGE = 'Usage: cli.js list | register-lab | assess <instance-id> | show <assessment-id>';

async function main(): Promise<number> {
  const [command, argument, ...extra] = process.argv.slice(2);
  const takesArgument = command === 'assess' || command === 'show';
  if (!command || !['list', 'register-lab', 'assess', 'show'].includes(command) || extra.length || takesArgument !== (argument !== undefined)) {
    console.error(USAGE);
    return 2;
  }
  const config = z.object({ DATABASE_HOST: z.string().min(1), DATABASE_NAME: z.string().min(1),
    DATABASE_USER: z.literal('hia_app'), DATABASE_PASSWORD_FILE: z.string().min(1),
    DATABASE_PORT: z.coerce.number().int().min(1).max(65535).default(5432) }).parse(process.env);
  const pool = createDatabasePool({ host: config.DATABASE_HOST, port: config.DATABASE_PORT, database: config.DATABASE_NAME,
    user: config.DATABASE_USER, passwordFile: config.DATABASE_PASSWORD_FILE, max: 1 });
  const stop = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => stop.abort());
  try {
    const repository = new AssuranceRepository(pool);
    const service = new AssuranceService(repository);
    const print = (value: unknown): void => console.log(JSON.stringify(value, null, 2));
    if (command === 'list') print(await service.listInstances());
    else if (command === 'register-lab') {
      for (const instance of labInstances) console.log(`${instance.instanceId}: ${await repository.register(instance)}`);
    } else if (command === 'show') print(await service.getAssessment(argument!));
    else {
      const assessment = await service.assess(argument!, stop.signal);
      print(assessment);
      return assessment.state === 'completed' ? 0 : 1;
    }
    return 0;
  } finally { await pool.end(); }
}
main().then((code) => { process.exit(code); }, (error: unknown) => {
  // Unexpected errors can carry connection details, so only known messages are shown.
  console.error(error instanceof AssuranceError ? error.message : 'Assurance command failed.');
  process.exit(1);
});
