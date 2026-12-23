import assert from 'node:assert/strict';
import type pg from 'pg';
import { randomUUID } from 'node:crypto';
import { createDatabasePool } from './pool.js';
import { RawEventRepository } from './repository.js';

async function verify(): Promise<void> {
  const pool = createDatabasePool({
    host: 'postgres',
    port: 5432,
    database: 'hia',
    user: 'hia_app',
    passwordFile: '/run/postgres/app-password',
    max: 1,
  });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const identity = await client.query(
      'SELECT current_user AS name, rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user',
    );
    assert.deepEqual(identity.rows[0], { name: 'hia_app', rolsuper: false, rolcreatedb: false, rolcreaterole: false });
    const repo = new RawEventRepository(client as unknown as pg.Pool);
    const event = {
      version: 1,
      eventId: randomUUID(),
      sourceId: 'synthetic-source',
      sourceType: 'cowrie',
      receivedAt: '2026-01-02T03:04:05.000Z',
      rawEvent: '{  "synthetic": true, "message": "line \n and unicode \u03a9" }',
    };
    assert.equal(await repo.insert(event), 'inserted');
    assert.equal(await repo.insert(event), 'duplicate');
    await assert.rejects(repo.insert({ ...event, rawEvent: 'distinct event' }), /conflicts/);
    assert.equal((await repo.findByPublicationId(event.eventId))?.rawEvent, event.rawEvent);
    assert.equal(await repo.insert({ ...event, eventId: randomUUID() }), 'inserted');
    assert.equal(await repo.findByPublicationId(randomUUID()), null);
    const insertNormalized = `INSERT INTO hia.normalized_events (raw_event_id, category, attributes) VALUES ($1, $2, $3::jsonb)`;
    await client.query(insertNormalized, [event.eventId, 'other', '{}']);
    for (const [id, category, attributes, code] of [
      [event.eventId, 'other', '{}', '23505'],
      [randomUUID(), 'other', '{}', '23503'],
      [randomUUID(), 'invalid', '{}', '23514'],
      [randomUUID(), 'other', '[]', '23514'],
    ]) {
      await client.query('SAVEPOINT invalid_normalized');
      await assert.rejects(
        client.query(insertNormalized, [id, category, attributes]),
        (error: { code?: string }) => error.code === code,
      );
      await client.query('ROLLBACK TO SAVEPOINT invalid_normalized');
    }
    for (const sql of [
      'DELETE FROM hia.normalized_events',
      'UPDATE hia.normalized_events SET category = category',
      'CREATE TABLE hia.unauthorized (id int)',
      'CREATE ROLE hia_unauthorized',
      'DELETE FROM hia.raw_events',
      'UPDATE hia.raw_events SET source_id = source_id',
      'SELECT * FROM hia.schema_migrations',
    ]) {
      await client.query('SAVEPOINT denied');
      await assert.rejects(client.query(sql), (error: { code?: string }) => error.code === '42501');
      await client.query('ROLLBACK TO SAVEPOINT denied');
    }
    await client.query('ROLLBACK');
    console.log(
      'Application role, repository, preservation, duplicates and permissions verified; synthetic transaction rolled back.',
    );
  } finally {
    client.release();
    await pool.end();
  }
}
verify().catch((error: unknown) => {
  console.error('Database verification failed:', error);
  process.exitCode = 1;
});
