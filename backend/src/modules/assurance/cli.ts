import { z } from 'zod';
import { connect } from 'amqplib';
import { readFileSync } from 'node:fs';
import { createCommandPool } from '../database/pool.js';
import { QuarantineRepository } from '../messaging/quarantine.js';
import { RAW_TOPOLOGY } from '../messaging/publisher.js';
import { fileInput } from './input.js';
import { labInstances } from './lab.js';
import { AssessmentRequestRepository, AssuranceManagement, formatReport } from './management.js';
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
  const broker = z
    .object({
      RABBITMQ_HOST: z.string().min(1),
      RABBITMQ_PORT: z.coerce.number().int().min(1).max(65535).default(5672),
      RABBITMQ_USER: z.string().min(1),
      RABBITMQ_VHOST: z.string().min(1),
      RABBITMQ_PASSWORD_FILE: z.string().min(1),
    })
    .safeParse(process.env);
  if (!broker.success) return undefined;
  const b = broker.data;
  return async () => {
    const connection = await connect(
      {
        protocol: 'amqp',
        hostname: b.RABBITMQ_HOST,
        port: b.RABBITMQ_PORT,
        username: b.RABBITMQ_USER,
        password: readFileSync(b.RABBITMQ_PASSWORD_FILE, 'utf8').trim(),
        vhost: b.RABBITMQ_VHOST,
      },
      { timeout: BROKER_TIMEOUT_MS },
    ).catch((error: Error) => {
      // amqplib reports its own connection timeout without an error code.
      throw error.message === 'connect ETIMEDOUT' ? Object.assign(error, { code: 'ETIMEDOUT' }) : error;
    });
    connection.on('error', () => {});
    try {
      const channel = await connection.createChannel();
      channel.on('error', () => {});
      const queue = await channel.checkQueue(RAW_TOPOLOGY.queue);
      return { messages: queue.messageCount, consumers: queue.consumerCount };
    } finally {
      await connection.close().catch(() => {});
    }
  };
}

// The probe's own connection limits allow about 45 seconds; the interaction needs a few.
const PROBE_LABEL_SECONDS = 90,
  INTERACTION_LABEL_SECONDS = 60;
const ARGUMENTS: Readonly<Record<string, readonly [minimum: number, maximum: number]>> = {
  list: [0, 0],
  'register-lab': [0, 0],
  request: [1, 1],
  status: [1, 1],
  latest: [1, 1],
  history: [1, 2],
  show: [1, 1],
  report: [1, 1],
  compare: [2, 2],
  assess: [1, 1],
  begin: [1, 1],
  claim: [1, 20],
  'label-probe': [2, 2],
  'label-interaction': [1, 1],
  run: [1, 1],
  interrupt: [1, 1],
};
const USAGE =
  'Usage: cli.js list | register-lab | request <instance-id> | status <request-id> | latest <instance-id>\n' +
  '       | history <instance-id> [before-assessment-id] | show <assessment-id> | report <assessment-id> | compare <assessment-id> <assessment-id> | assess <instance-id>\n' +
  'Used by assess.py: begin <instance-id> | claim <instance-id>... | label-probe <assessment-id> <address> | label-interaction <assessment-id> | run <assessment-id> | interrupt <assessment-id>';

async function main(): Promise<number> {
  const [command = '', ...parameters] = process.argv.slice(2);
  const [argument = '', second = ''] = parameters;
  const [minimum, maximum] = Object.hasOwn(ARGUMENTS, command) ? ARGUMENTS[command]! : [Infinity, 0];
  if (parameters.length < minimum || parameters.length > maximum) {
    console.error(USAGE);
    return 2;
  }
  const pool = createCommandPool();
  const stop = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => stop.abort());
  try {
    const repository = new AssuranceRepository(pool);
    const activities = new TestActivityRepository(pool);
    // Isolated failure tests shorten the wait; it cannot be extended.
    const waitMs = z.coerce
      .number()
      .int()
      .min(1000)
      .max(STORAGE_WAIT_MS)
      .default(STORAGE_WAIT_MS)
      .parse(process.env.ASSURANCE_WAIT_MS);
    const input = fileInput(INPUT_DIRECTORY),
      queueStatus = queueStatusReader();
    const service = new AssuranceService(repository, [
      ...createPlatformChecks({ input, quarantineCount: () => new QuarantineRepository(pool).count(), queueStatus }),
      ...createCollectionChecks({
        input,
        repository: new CollectionRepository(pool),
        activity: (id) => activities.find(id),
        queueStatus,
        waitMs,
      }),
    ]);
    const requests = new AssessmentRequestRepository(pool);
    const management = new AssuranceManagement(repository, requests);
    const print = (value: unknown): void => console.log(JSON.stringify(value, null, 2));
    if (command === 'list') print(await management.listInstances());
    else if (command === 'register-lab') {
      for (const instance of labInstances)
        console.log(`${instance.instanceId}: ${await repository.register(instance)}`);
    } else if (command === 'request') print(await management.requestAssessment(argument));
    else if (command === 'status') print(await management.getRequest(argument));
    else if (command === 'latest') print(await management.getLatestReport(argument));
    else if (command === 'history') print(await management.listHistory(argument, second ? { before: second } : {}));
    else if (command === 'show') print(await management.getReport(argument));
    else if (command === 'report') console.log(formatReport(await management.getReport(argument)));
    else if (command === 'compare') print(await management.compare(argument, second));
    else if (command === 'claim') {
      const claimed = await requests.claim(parameters, service.maximumMs(COLLECTION_MS));
      print(claimed && { ...claimed, instance: await repository.find(claimed.instanceId) });
    } else if (command === 'interrupt')
      await repository.interrupt((await service.getAssessment(argument)).assessmentId);
    else if (command === 'begin') print(await service.begin(argument, COLLECTION_MS));
    else if (command === 'label-probe' || command === 'label-interaction') {
      const { assessmentId, instanceId } = await service.getAssessment(argument);
      print(
        await activities.record(
          command === 'label-probe'
            ? {
                purpose: 'service-probe',
                instanceId,
                assessmentId,
                match: { address: second },
                seconds: PROBE_LABEL_SECONDS,
              }
            : {
                purpose: 'controlled-interaction',
                instanceId,
                assessmentId,
                match: 'marker',
                seconds: INTERACTION_LABEL_SECONDS,
              },
        ),
      );
    } else {
      const assessment =
        command === 'run' ? await service.run(argument, stop.signal) : await service.assess(argument, stop.signal);
      print(await management.getReport(assessment.assessmentId));
      return assessment.state === 'completed' ? 0 : 1;
    }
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
    // Unexpected errors can carry connection details, so only known messages are shown.
    console.error(error instanceof AssuranceError ? error.message : 'Assurance command failed.');
    process.exit(1);
  },
);
