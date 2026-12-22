import { readFileSync } from 'node:fs';
import pg from 'pg';

// Explicit operator command: this credential is never mounted into the application service.
async function migrate(): Promise<void> {
  const password = readFileSync('/run/postgres/password', 'utf8').trim();
  const appPassword = readFileSync('/run/postgres/app-password', 'utf8').trim();
  if (!password || !appPassword) throw new Error('Missing database credential');
  const client = new pg.Client({ host: 'postgres', port: 5432, database: 'hia', user: 'hia_admin', password, connectionTimeoutMillis: 5000 });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(hashtext('hia_migrations'))");
    const role = await client.query("SELECT 1 FROM pg_roles WHERE rolname = 'hia_app'");
    if (!role.rowCount) {
      const escaped = appPassword.replace(/'/g, "''");
      await client.query(`CREATE ROLE hia_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped}'`);
    }
    await client.query(`REVOKE ALL ON DATABASE hia FROM PUBLIC;
      GRANT CONNECT ON DATABASE hia TO hia_app;
      CREATE SCHEMA IF NOT EXISTS hia AUTHORIZATION hia_admin;
      REVOKE ALL ON SCHEMA hia FROM PUBLIC;
      GRANT USAGE ON SCHEMA hia TO hia_app;
      REVOKE CREATE ON SCHEMA public FROM PUBLIC;
      CREATE TABLE IF NOT EXISTS hia.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());`);
    const done = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 1');
    if (!done.rowCount) {
      await client.query(`CREATE TABLE hia.raw_events (
        publication_id uuid PRIMARY KEY,
        source_id text NOT NULL CHECK (length(source_id) > 0),
        honeypot_type text NOT NULL CHECK (length(honeypot_type) > 0),
        received_at timestamptz NOT NULL,
        envelope_version integer NOT NULL CHECK (envelope_version > 0),
        raw_event jsonb NOT NULL CHECK (jsonb_typeof(raw_event) = 'string'),
        inserted_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE INDEX raw_events_source_id_idx ON hia.raw_events (source_id);
      CREATE INDEX raw_events_received_at_idx ON hia.raw_events (received_at);
      CREATE INDEX raw_events_inserted_at_idx ON hia.raw_events (inserted_at);
      INSERT INTO hia.schema_migrations(version) VALUES (1);`);
    }
    await client.query('GRANT SELECT, INSERT ON hia.raw_events TO hia_app');
    await client.query('COMMIT');
    console.log('Database migrations complete.');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { await client.end(); }
}
migrate().catch(() => { console.error('Database migration failed.'); process.exitCode = 1; });
