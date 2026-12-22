import { z } from 'zod';
import { connect } from 'amqplib';
import { readFileSync } from 'node:fs';
import { createDatabasePool } from '../database/pool.js';
import { QuarantineRepository } from '../messaging/quarantine.js';
import { RAW_TOPOLOGY } from '../messaging/publisher.js';
import { fileInput } from './input.js';
import { labInstances } from './lab.js';
import { AssuranceError } from './model.js';
import { TestActivityRepository } from '../intelligence/test-activity.js';
import { CollectionRepository, createCollectionChecks, STORAGE_WAIT_MS } from './collection-checks.js';
import { createPlatformChecks } from './platform-checks.js';
import { AssuranceRepository } from './repository.js';
import { AssuranceService, COLLECTION_MS } from './service.js';

// Mounted read-only by infrastructure/assurance/assess.py. Without it, the affected checks are Not Assessed.
const INPUT_DIRECTORY = '/run/assurance';
const BROKER_TIMEOUT_MS = 5000;

/** Reads queue counts with the worker's restricted identity; it consumes nothing. */
function queueStatusReader(): (() => Promise<{ messages: number; consumers: number }>) | undefined {
  const broker = z.object({ RABBITMQ_HOST: z.string().min(1), RABBITMQ_PORT: z.coerce.number().int().min(1).max(65535).default(5672),
    RABBITMQ_USER: z.string().min(1), RABBITMQ_VHOST: z.string().min(1), RABBITMQ_PASSWORD_FILE: z.string().min(1) }).safeParse(process.env);
  if (!broker.success) return undefined;
  const b = broker.data;
  return async () => {
    const connection = await connect({ protocol: 'amqp', hostname: b.RABBITMQ_HOST, port: b.RABBITMQ_PORT, username: b.RABBITMQ_USER,
      password: readFileSync(b.RABBITMQ_PASSWORD_FILE, 'utf8').trim(), vhost: b.RABBITMQ_VHOST }, { timeout: BROKER_TIMEOUT_MS }).catch((error: Error) => {
      // amqplib reports its own connection timeout without an error code.
      throw error.message === 'connect ETIMEDOUT' ? Object.assign(error, { code: 'ETIMEDOUT' }) : error;
    });
    connection.on('error', () => {});
    try {
      const channel = await connection.createChannel();
      channel.on('error', () => {});
      const queue = await channel.checkQueue(RAW_TOPOLOGY.queue);
      return { messages: queue.messageCount, consumers: queue.consumerCount };
    } finally { await connection.close().catch(() => {}); }
  };
}

// The probe's own connection limits allow about 45 seconds; the interaction needs a few.
const PROBE_LABEL_SECONDS = 90, INTERACTION_LABEL_SECONDS = 60;
const ARGUMENTS: Readonly<Record<string, number>> = { list: 0, 'register-lab': 0, assess: 1, show: 1, begin: 1, run: 1, 'label-probe': 2, 'label-interaction': 1 };
const USAGE = 'Usage: cli.js list | register-lab | assess <instance-id> | show <assessment-id>\n'
  + 'Used by assess.py: begin <instance-id> | label-probe <assessment-id> <address> | label-interaction <assessment-id> | run <assessment-id>';

async function main(): Promise<number> {
  const [command = '', argument = '', address = ''] = process.argv.slice(2);
  if (!Object.hasOwn(ARGUMENTS, command) || process.argv.length - 3 !== ARGUMENTS[command]) {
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
    const activities = new TestActivityRepository(pool);
    // Isolated failure tests shorten the wait; it cannot be extended.
    const waitMs = z.coerce.number().int().min(1000).max(STORAGE_WAIT_MS).default(STORAGE_WAIT_MS).parse(process.env.ASSURANCE_WAIT_MS);
    const input = fileInput(INPUT_DIRECTORY), queueStatus = queueStatusReader();
    const service = new AssuranceService(repository, [
      ...createPlatformChecks({ input, quarantineCount: () => new QuarantineRepository(pool).count(), queueStatus }),
      ...createCollectionChecks({ input, repository: new CollectionRepository(pool), activity: (id) => activities.find(id), queueStatus, waitMs })]);
    const print = (value: unknown): void => console.log(JSON.stringify(value, null, 2));
    if (command === 'list') print(await service.listInstances());
    else if (command === 'register-lab') {
      for (const instance of labInstances) console.log(`${instance.instanceId}: ${await repository.register(instance)}`);
    } else if (command === 'show') print(await service.getAssessment(argument));
    else if (command === 'begin') print(await service.begin(argument, COLLECTION_MS));
    else if (command === 'label-probe' || command === 'label-interaction') {
      const { assessmentId, instanceId } = await service.getAssessment(argument);
      print(await activities.record(command === 'label-probe'
        ? { purpose: 'service-probe', instanceId, assessmentId, match: { address }, seconds: PROBE_LABEL_SECONDS }
        : { purpose: 'controlled-interaction', instanceId, assessmentId, match: 'marker', seconds: INTERACTION_LABEL_SECONDS }));
    } else {
      const assessment = command === 'run' ? await service.run(argument, stop.signal) : await service.assess(argument, stop.signal);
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
