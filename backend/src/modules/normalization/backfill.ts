import { z } from 'zod';
import { createCommandPool } from '../database/pool.js';
import { NormalizingEventStore } from './processor.js';

async function main(): Promise<void> {
  const config = z
    .object({
      NORMALIZATION_BATCH_SIZE: z.coerce.number().int().min(1).max(100).default(50),
      NORMALIZATION_SOURCE_ID: z
        .string()
        .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/)
        .optional(),
    })
    .parse(process.env);
  const pool = createCommandPool();
  try {
    const count = await new NormalizingEventStore(pool).backfill(
      config.NORMALIZATION_BATCH_SIZE,
      config.NORMALIZATION_SOURCE_ID,
    );
    console.log(`Normalization batch scanned ${count} records.`);
  } finally {
    await pool.end();
  }
}
main().catch(() => {
  console.error('Normalization batch failed.');
  process.exitCode = 1;
});
