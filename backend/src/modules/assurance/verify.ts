import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { labInstances } from './lab.js';
import { AssuranceError } from './model.js';
import { AssuranceRepository } from './repository.js';
import { AssuranceService } from './service.js';
import { fileInput } from './input.js';
import { createPlatformChecks } from './platform-checks.js';

/** Uses the restricted application role; everything is rolled back. */
async function main(): Promise<void> {
  const client = new pg.Client({ host: 'postgres', database: 'hia', user: 'hia_app',
    password: readFileSync('/run/postgres/app-password', 'utf8').trim() });
  await client.connect();
  const denied = async (sql: string, code: string, values: unknown[] = []): Promise<void> => {
    await client.query('SAVEPOINT denied');
    await assert.rejects(client.query(sql, values), (error: { code?: string }) => error.code === code);
    await client.query('ROLLBACK TO SAVEPOINT denied');
  };
  try {
    await client.query('BEGIN');
    const repository = new AssuranceRepository(client as unknown as pg.Pool);
    const suffix = randomUUID();
    const instance = { ...labInstances[1]!, instanceId: `verify-${suffix}`, sourceId: `source-${suffix}` };
    assert.equal(await repository.register(instance), 'registered');
    assert.equal(await repository.register(instance), 'unchanged');
    await assert.rejects(repository.register({ ...instance, name: 'Changed' }), AssuranceError);
    await assert.rejects(repository.register({ ...instance, instanceId: `other-${suffix}` }), AssuranceError);
    assert.deepEqual(await repository.find(instance.instanceId), instance);

    const service = new AssuranceService(repository, createPlatformChecks({ input: fileInput('/nonexistent'), quarantineCount: async () => 0 }));
    const unavailable = await service.assess(instance.instanceId);
    assert.equal(unavailable.state, 'completed'); assert.equal(unavailable.overallResult, 'Not Assessed');
    assert.ok(unavailable.checks.every((c) => c.status === 'Not Assessed' || c.checkId === 'pipeline.postgresql'));
    assert.ok(Date.parse(unavailable.completedAt!) >= Date.parse(unavailable.startedAt));
    const passed = await new AssuranceService(repository, [{ id: 'synthetic', category: 'health',
      run: async () => ({ status: 'Passed', evidence: { list: ['a'], n: 1 } }) }]).assess(instance.instanceId);
    assert.equal(passed.overallResult, 'Passed'); assert.deepEqual(passed.checks[0]!.evidence, { list: ['a'], n: 1 });
    await assert.rejects(service.assess(`missing-${suffix}`), AssuranceError);

    // A process that died leaves a running row: missing results block completion, and expiry shows it as interrupted.
    const incomplete = await repository.start(instance.instanceId, 60_000);
    assert.equal(await repository.complete(incomplete, 'Passed', 1), false);
    assert.equal((await repository.get(incomplete))?.state, 'running');
    const dead = await repository.start(instance.instanceId, 0);
    assert.equal(await repository.complete(dead, 'Passed', 0), false);
    const expired = await repository.get(dead);
    assert.equal(expired?.state, 'interrupted'); assert.equal(expired?.overallResult, null); assert.equal(expired?.completedAt, null);
    await repository.interrupt(incomplete);
    assert.equal(await repository.complete(incomplete, 'Passed', 0), false);

    await denied("UPDATE hia.assessments SET overall_result='Passed' WHERE assessment_id=$1", '23514', [dead]);
    await denied("INSERT INTO hia.assessments(assessment_id,instance_id,expires_at,state) VALUES (gen_random_uuid(),$1,now(),'completed')", '42501', [instance.instanceId]);
    await denied('INSERT INTO hia.assessments(assessment_id,instance_id,expires_at) VALUES (gen_random_uuid(),$1,now())', '23503', [`missing-${suffix}`]);
    for (const sql of ["UPDATE hia.honeypot_instances SET name='x'", "UPDATE hia.assessment_check_results SET status='Passed'",
      'UPDATE hia.assessments SET expires_at=now()', 'DELETE FROM hia.honeypot_instances', 'DELETE FROM hia.assessments',
      'DELETE FROM hia.assessment_check_results']) await denied(sql, '42501');
    console.log('Assurance PostgreSQL verification passed; synthetic transaction rolled back.');
  } finally { await client.query('ROLLBACK').catch(() => {}); await client.end(); }
}
main().catch((error: unknown) => { console.error('Assurance PostgreSQL verification failed.', error instanceof assert.AssertionError ? error.message : ''); process.exitCode = 1; });
