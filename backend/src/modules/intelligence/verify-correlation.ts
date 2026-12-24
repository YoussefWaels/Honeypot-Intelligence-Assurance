import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { CorrelationRepository } from './correlation.js';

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
    const a = `correlation-cowrie-${randomUUID()}`;
    const b = `correlation-canary-${randomUUID()}`;
    const add = async (
      id: string,
      instance: string,
      kind: string,
      occurred: string | null,
      received: string,
      ip: string | null,
      protocol: string | null,
    ): Promise<void> => {
      await client.query(
        `INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
        VALUES ($1,$2,$3,$4,1,'"fixture"'::jsonb)`,
        [id, instance, kind, received],
      );
      await client.query(
        `INSERT INTO hia.normalized_events(raw_event_id, occurred_at, source_ip, category, protocol, attributes)
        VALUES ($1,$2,$3,'connection',$4,'{}')`,
        [id, occurred, ip, protocol],
      );
    };
    const ids = Array.from({ length: 8 }, () => randomUUID()).sort();
    const t = (seconds: string): string => `2031-02-01T00:00:${seconds}Z`;
    await add(ids[1]!, a, 'cowrie', t('00.000001'), t('30'), '192.0.2.10', 'ssh');
    await add(ids[0]!, b, 'opencanary', t('00.000001'), t('30'), '192.0.2.10', 'http');
    await add(ids[2]!, a, 'cowrie', null, t('09.999999'), '192.0.2.10', null);
    await add(ids[3]!, b, 'opencanary', t('10.000001'), t('30'), '192.0.2.10', 'ftp');
    await add(ids[4]!, a, 'cowrie', t('14'), t('30'), '192.0.2.10', null);
    await add(ids[5]!, b, 'opencanary', t('05'), t('30'), null, 'http');
    await add(ids[6]!, b, 'opencanary', t('05'), t('30'), '192.0.2.11', 'http');
    await add(ids[7]!, 'stage65-broker-synthetic', 'cowrie', t('06'), t('30'), '192.0.2.11', 'ssh');
    const repo = new CorrelationRepository(client as unknown as Pick<pg.Pool, 'query'>);
    const filters = {
      scope: 'all' as const,
      from: t('00'),
      to: t('40'),
      instanceIds: [a, b, 'stage65-broker-synthetic'],
    };
    const all = await repo.correlate({ filters, windowSeconds: 10 });
    assert.equal(all.correlations.length, 3);
    assert.deepEqual(
      all.correlations[0]!.evidence.map((e) => e.publicationId),
      [ids[0], ids[1], ids[2]],
    );
    assert.deepEqual(all.correlations[0]!.instances.map((i) => i.honeypotType).sort(), ['cowrie', 'opencanary']);
    assert.equal(all.correlations[0]!.to, '2031-02-01T00:00:09.999999Z');
    assert.deepEqual(
      all.correlations[1]!.evidence.map((e) => e.publicationId),
      [ids[6], ids[7]],
    );
    assert.deepEqual(
      all.correlations[2]!.evidence.map((e) => e.publicationId),
      [ids[3], ids[4]],
    );
    const scoped = await repo.correlate({ filters: { ...filters, scope: 'exclude-known-test' }, windowSeconds: 10 });
    assert.equal(scoped.correlations.length, 2);
    assert.ok(scoped.correlations.every((g) => g.sourceIp === '192.0.2.10'));
    const filtered = await repo.correlate({
      filters: { ...filters, honeypotTypes: ['cowrie'], services: ['ssh'] },
      windowSeconds: 10,
    });
    assert.deepEqual(filtered.correlations, []);
    await add(
      randomUUID(),
      'cowrie-lab',
      'cowrie',
      '2026-12-22T14:19:52Z',
      '2026-12-22T14:20:10Z',
      '192.0.2.253',
      'ssh',
    );
    await add(
      randomUUID(),
      'opencanary-lab',
      'opencanary',
      '2026-12-22T14:19:53Z',
      '2026-12-22T14:20:10Z',
      '192.0.2.253',
      'http',
    );
    await add(
      randomUUID(),
      'cowrie-lab',
      'cowrie',
      '2026-12-22T14:21:00Z',
      '2026-12-22T14:21:00Z',
      '192.0.2.253',
      'ssh',
    );
    await add(
      randomUUID(),
      'opencanary-lab',
      'opencanary',
      '2026-12-22T14:21:01Z',
      '2026-12-22T14:21:01Z',
      '192.0.2.253',
      'http',
    );
    const lab = {
      scope: 'all' as const,
      from: '2026-12-22T14:19:00Z',
      to: '2026-12-22T14:22:00Z',
      sourceIps: ['192.0.2.253'],
      instanceIds: ['cowrie-lab', 'opencanary-lab'],
    };
    assert.equal((await repo.correlate({ filters: lab, windowSeconds: 10 })).correlations.length, 2);
    const excluded = await repo.correlate({ filters: { ...lab, scope: 'exclude-known-test' }, windowSeconds: 10 });
    assert.equal(excluded.correlations.length, 1);
    assert.equal(excluded.correlations[0]!.from, '2026-12-22T14:21:00.000000Z');
    console.log('Correlation PostgreSQL verification passed; synthetic transaction rolled back.');
  } finally {
    await client.query('ROLLBACK');
    await client.end();
  }
}
main().catch(() => {
  console.error('Correlation PostgreSQL verification failed.');
  process.exitCode = 1;
});
