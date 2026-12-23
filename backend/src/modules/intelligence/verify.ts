import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { IntelligenceRepository } from './repository.js';

// All inserts and assertions share one transaction and are rolled back, even on failure.
async function main(): Promise<void> {
  const client = new pg.Client({
    host: 'postgres',
    database: 'hia',
    user: 'hia_app',
    password: readFileSync('/run/postgres/app-password', 'utf8').trim(),
  });
  await client.connect();
  try {
    await client.query('BEGIN');
    const source = `test-${randomUUID()}`;
    const insert = async (
      id: string,
      instance: string,
      occurred: string | null,
      received: string,
      ip: string | null,
      category: string,
      protocol: string | null,
      type: string | null,
    ): Promise<void> => {
      await client.query(
        `INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
        VALUES ($1,$2,'cowrie',$3,1,'"fixture"'::jsonb)`,
        [id, instance, received],
      );
      await client.query(
        `INSERT INTO hia.normalized_events(raw_event_id, occurred_at, source_ip, category, protocol, original_event_type, attributes)
        VALUES ($1,$2,$3,$4,$5,$6,'{}')`,
        [id, occurred, ip, category, protocol, type],
      );
    };
    await insert(
      randomUUID(),
      source,
      '2030-01-01T00:00:00Z',
      '2030-01-03T00:00:00Z',
      '192.0.2.1',
      'connection',
      'ssh',
      'connect',
    );
    await insert(randomUUID(), source, null, '2030-01-01T12:00:00Z', '192.0.2.1', 'authentication', null, null);
    await insert(
      randomUUID(),
      source,
      '2030-01-02T00:00:00Z',
      '2030-01-02T00:00:00Z',
      '2001:db8::1',
      'connection',
      'ssh',
      'connect',
    );
    const repo = new IntelligenceRepository(client as unknown as Pick<pg.Pool, 'query'>);
    type Stats = {
      total: string;
      uniqueSourceIps: string;
      breakdown: { kind: string; value: string | null; extra: string | null; count: string }[];
    };
    const run = async (filter: Parameters<typeof repo.statistics>[0]): Promise<Stats> =>
      (await repo.statistics(filter)) as Stats;
    const base = { scope: 'all' as const, instanceIds: [source] };
    const stats = await run(base);
    assert.equal(stats.total, '3');
    assert.equal(stats.uniqueSourceIps, '2');
    assert.ok(stats.breakdown.some((x) => x.kind === 'services' && x.value === null && x.count === '1'));
    assert.ok(stats.breakdown.some((x) => x.kind === 'eventTypes' && x.value === null && x.count === '1'));
    assert.ok(
      stats.breakdown.some(
        (x) => x.kind === 'instances' && x.value === source && x.extra === 'cowrie' && x.count === '3',
      ),
    );
    assert.ok(stats.breakdown.some((x) => x.kind === 'days' && x.value === '2030-01-01' && x.count === '2'));
    const combined = await run({
      ...base,
      from: '2030-01-01T00:00:00Z',
      to: '2030-01-02T00:00:00Z',
      sourceIps: ['192.0.2.1'],
      honeypotTypes: ['cowrie'],
      categories: ['connection'],
      services: ['ssh'],
    });
    assert.equal(combined.total, '1');
    assert.equal((await run({ ...base, from: '2030-01-02T00:00:00Z' })).total, '1');
    const empty = await run({ ...base, services: ['missing'] });
    assert.equal(empty.total, '0');
    assert.equal(empty.uniqueSourceIps, '0');
    assert.deepEqual(empty.breakdown, []);
    assert.equal((await run({ ...base, scope: 'exclude-known-test' })).total, '3');
    const synthetic = 'stage65-broker-synthetic';
    await insert(randomUUID(), synthetic, '2030-01-01T00:00:00Z', '2030-01-01T00:00:00Z', null, 'other', null, null);
    assert.equal(
      (await run({ scope: 'exclude-known-test', instanceIds: [synthetic], from: '2030-01-01T00:00:00Z' })).total,
      '0',
    );
    await insert(
      randomUUID(),
      'cowrie-lab',
      '2026-12-22T14:19:52Z',
      '2026-12-22T14:20:10Z',
      '192.0.2.254',
      'connection',
      'ssh',
      'connect',
    );
    await insert(
      randomUUID(),
      'cowrie-lab',
      '2026-12-22T14:21:00Z',
      '2026-12-22T14:21:00Z',
      '192.0.2.254',
      'connection',
      'ssh',
      'connect',
    );
    const window = {
      instanceIds: ['cowrie-lab'],
      sourceIps: ['192.0.2.254'],
      from: '2026-12-22T14:19:00Z',
      to: '2026-12-22T14:22:00Z',
    };
    assert.equal((await run({ ...window, scope: 'all' })).total, '2');
    assert.equal((await run({ ...window, scope: 'exclude-known-test' })).total, '1');
    // OpenCanary's own startup messages have no source address. Only those are left out of operational results.
    const own = async (type: string, ip: string | null, honeypot: 'cowrie' | 'opencanary'): Promise<void> => {
      const id = randomUUID();
      await client.query(
        "INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event) VALUES ($1,$2,$3,'2030-02-01T00:00:00Z',1,'\"fixture\"')",
        [id, source, honeypot],
      );
      await client.query(
        "INSERT INTO hia.normalized_events(raw_event_id, source_ip, category, original_event_type, attributes) VALUES ($1,$2,'other',$3,'{}')",
        [id, ip, type],
      );
    };
    const february = { instanceIds: [source], from: '2030-02-01T00:00:00Z' };
    for (let n = 0; n < 3; n++) await own('1001', null, 'opencanary');
    assert.deepEqual(
      [
        (await run({ ...february, scope: 'exclude-known-test' })).total,
        (await run({ ...february, scope: 'all' })).total,
      ],
      ['0', '3'],
    );
    await own('1001', '192.0.2.9', 'opencanary');
    await own('1001', null, 'cowrie');
    await own('3000', null, 'opencanary');
    assert.equal((await run({ ...february, scope: 'exclude-known-test' })).total, '3');
    console.log('Intelligence PostgreSQL verification passed; synthetic transaction rolled back.');
  } finally {
    await client.query('ROLLBACK');
    await client.end();
  }
}
main().catch((error: unknown) => {
  console.error('Intelligence PostgreSQL verification failed.', error instanceof Error ? error.message : '');
  process.exitCode = 1;
});
