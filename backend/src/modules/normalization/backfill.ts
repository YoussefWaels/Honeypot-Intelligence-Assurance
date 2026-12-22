import { z } from 'zod';
import { createDatabasePool } from '../database/pool.js';
import { NormalizingEventStore } from './processor.js';

async function main(): Promise<void> {
  const config = z.object({ DATABASE_HOST: z.string().min(1), DATABASE_NAME: z.string().min(1),
    DATABASE_USER: z.literal('hia_app'), DATABASE_PASSWORD_FILE: z.string().min(1),
    DATABASE_PORT: z.coerce.number().int().min(1).max(65535).default(5432),
    NORMALIZATION_BATCH_SIZE: z.coerce.number().int().min(1).max(100).default(50),
    NORMALIZATION_SOURCE_ID: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/).optional(),
  }).parse(process.env);
  const pool = createDatabasePool({ host: config.DATABASE_HOST, port: config.DATABASE_PORT,
    database: config.DATABASE_NAME, user: config.DATABASE_USER, passwordFile: config.DATABASE_PASSWORD_FILE, max: 1 });
  try {
    const count = await new NormalizingEventStore(pool).backfill(config.NORMALIZATION_BATCH_SIZE, config.NORMALIZATION_SOURCE_ID);
    console.log(`Normalization batch scanned ${count} records.`);
  } finally { await pool.end(); }
}
main().catch(() => { console.error('Normalization batch failed.'); process.exitCode = 1; });
