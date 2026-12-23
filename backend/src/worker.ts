import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { createLogger } from './logger.js';
import { createDatabasePool } from './modules/database/pool.js';
import { NormalizingEventStore } from './modules/normalization/processor.js';
import { createWorkerHealth } from './modules/messaging/health.js';
import { AnalysisProcessor, AnalysisStore } from './modules/intelligence/automatic.js';
import { RetentionProcessor, RetentionStore } from './modules/retention/worker.js';
import { QuarantineRepository } from './modules/messaging/quarantine.js';
import { RawEventConsumer } from './modules/messaging/consumer.js';

const logger = createLogger();
const config = z.object({
  DATABASE_HOST: z.string().trim().min(1), DATABASE_NAME: z.string().trim().min(1),
  DATABASE_USER: z.literal('hia_app'), DATABASE_PASSWORD_FILE: z.string().min(1),
  DATABASE_PORT: z.coerce.number().int().min(1).max(65535).default(5432),
  DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(5).default(3),
  RABBITMQ_HOST: z.string().trim().min(1), RABBITMQ_PORT: z.coerce.number().int().min(1).max(65535).default(5672),
  RABBITMQ_USER: z.literal('hia-consumer'), RABBITMQ_VHOST: z.string().min(1), RABBITMQ_PASSWORD_FILE: z.string().min(1),
}).safeParse(process.env);
if (!config.success) { logger.error('Invalid worker configuration'); process.exitCode = 1; }
else {
  try {
    const c = config.data;
    const password = readFileSync(c.RABBITMQ_PASSWORD_FILE, 'utf8').trim();
    if (!password) throw new Error('Missing credential');
    const pool = createDatabasePool({ host: c.DATABASE_HOST, port: c.DATABASE_PORT, database: c.DATABASE_NAME,
      user: c.DATABASE_USER, passwordFile: c.DATABASE_PASSWORD_FILE, max: c.DATABASE_POOL_MAX });
    const consumer = new RawEventConsumer({ hostname: c.RABBITMQ_HOST, port: c.RABBITMQ_PORT,
      username: c.RABBITMQ_USER, password, vhost: c.RABBITMQ_VHOST }, new NormalizingEventStore(pool), logger);
    const analysis = new AnalysisProcessor(new AnalysisStore(pool), logger);
    const retention = new RetentionProcessor(new RetentionStore(pool), logger);
    const health = createWorkerHealth(() => consumer.getStatus(), async () => { await pool.query(`SELECT 1 FROM hia.raw_events r LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id
      LEFT JOIN hia.normalization_failures f ON f.raw_event_id = r.publication_id LIMIT 0`); return true; }, () => analysis.getStatus(), () => new QuarantineRepository(pool).count());
    health.listen(3001, '127.0.0.1');
    consumer.start();
    analysis.start();
    retention.start();
    let stopping = false;
    const shutdown = (): void => {
      if (stopping) return;
      stopping = true;
      health.close();
      void Promise.all([consumer.close(), analysis.close(), retention.close()]).then(() => pool.end()).catch(() => { logger.error('Worker shutdown failed'); process.exitCode = 1; });
    };
    process.once('SIGTERM', shutdown); process.once('SIGINT', shutdown);
  } catch { logger.error('Worker initialization failed'); process.exitCode = 1; }
}
