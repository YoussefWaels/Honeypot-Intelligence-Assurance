import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { IntelligenceRepository } from './repository.js';

async function main(): Promise<void> {
  const pool = new pg.Pool({
    host: 'postgres',
    database: 'hia',
    user: 'hia_app',
    password: readFileSync('/run/postgres/app-password', 'utf8').trim(),
    max: 1,
  });
  try {
    const ids = [
      '260c7527-8bb9-4d5f-8897-135de994637a',
      '5d08d0ba-d966-4af7-98af-d123f3c50998',
      'b35be4d5-97e7-4137-9e5a-f2746e33d8b5',
      'e8e3996c-1e0e-49af-b436-6aae47391860',
      '774aa276-1043-4c72-b110-c7ded9532a56',
      '52e6e493-626e-468a-9d1f-52a3c9bc4074',
    ];
    const evidence = await pool.query(
      'SELECT count(*)::int AS n FROM hia.normalized_events WHERE raw_event_id=ANY($1::uuid[]) AND analysis_pending=false',
      [ids],
    );
    assert.equal(evidence.rows[0].n, 6);
    const repo = new IntelligenceRepository(pool);
    const filter = {
      from: '2026-12-22T15:08:11Z',
      to: '2026-12-22T15:08:30Z',
      instanceIds: ['cowrie-lab', 'opencanary-lab'],
    };
    const all = await repo.statistics({ ...filter, scope: 'all' });
    const excluded = await repo.statistics({ ...filter, scope: 'exclude-known-test' });
    assert.equal(all.total, '6');
    assert.equal(excluded.total, '0');
    assert.ok(all.breakdown.some((x) => x.kind === 'instances' && x.value === 'cowrie-lab' && x.count === '2'));
    assert.ok(all.breakdown.some((x) => x.kind === 'instances' && x.value === 'opencanary-lab' && x.count === '4'));
    console.log(
      'Live controlled evidence: 6/6 processed, all-scope statistics 2 Cowrie + 4 OpenCanary, known-test scope 0.',
    );
  } finally {
    await pool.end();
  }
}
main().catch((error: unknown) => {
  console.error('Live scope and statistics verification failed:', error instanceof Error ? error.message : 'Error');
  process.exitCode = 1;
});
