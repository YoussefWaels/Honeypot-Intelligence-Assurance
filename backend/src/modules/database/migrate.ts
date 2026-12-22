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
    const normalized = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 2');
    if (!normalized.rowCount) {
      await client.query(`CREATE TABLE hia.normalized_events (
        raw_event_id uuid PRIMARY KEY REFERENCES hia.raw_events(publication_id),
        original_event_type text CHECK (length(original_event_type) > 0),
        category text NOT NULL CHECK (category IN ('connection', 'authentication', 'command', 'file activity', 'service interaction', 'other')),
        occurred_at timestamptz,
        original_timestamp text,
        source_ip inet CHECK (source_ip IS NULL OR masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END),
        source_port integer CHECK (source_port BETWEEN 0 AND 65535),
        destination_ip inet CHECK (destination_ip IS NULL OR masklen(destination_ip) = CASE family(destination_ip) WHEN 4 THEN 32 ELSE 128 END),
        destination_port integer CHECK (destination_port BETWEEN 0 AND 65535),
        protocol text CHECK (length(protocol) > 0),
        session_id text CHECK (length(session_id) > 0),
        message text,
        attributes jsonb NOT NULL CHECK (jsonb_typeof(attributes) = 'object')
      );
      INSERT INTO hia.schema_migrations(version) VALUES (2);`);
    }
    const failures = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 3');
    if (!failures.rowCount) {
      await client.query(`CREATE TABLE hia.normalization_failures (
        raw_event_id uuid PRIMARY KEY REFERENCES hia.raw_events(publication_id),
        outcome text NOT NULL CHECK (outcome IN ('malformed', 'unsupported')),
        reason text NOT NULL CHECK (reason IN ('invalid_cowrie_event', 'invalid_opencanary_event', 'unsupported_source', 'unpersistable_normalized_event')),
        recorded_at timestamptz NOT NULL DEFAULT now()
      );
      INSERT INTO hia.schema_migrations(version) VALUES (3);`);
    }
    await client.query('GRANT SELECT, INSERT ON hia.raw_events, hia.normalized_events, hia.normalization_failures TO hia_app');
    await client.query('COMMIT');
    console.log('Database migrations complete.');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { await client.end(); }
}
migrate().catch(() => { console.error('Database migration failed.'); process.exitCode = 1; });
