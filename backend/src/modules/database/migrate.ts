import { readFileSync } from 'node:fs';
import pg from 'pg';
import { addMissingRules } from '../intelligence/detection.js';
import { MIGRATIONS } from './migrations.js';

// Explicit operator command: this credential is never mounted into the application service.
async function migrate(): Promise<void> {
  const password = readFileSync('/run/postgres/password', 'utf8').trim();
  const appPassword = readFileSync('/run/postgres/app-password', 'utf8').trim();
  const webPassword = readFileSync('/run/postgres/web-password', 'utf8').trim();
  if (!password || !appPassword || !webPassword) throw new Error('Missing database credential');
  const client = new pg.Client({
    host: 'postgres',
    port: 5432,
    database: 'hia',
    user: 'hia_admin',
    password,
    connectionTimeoutMillis: 5000,
  });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(hashtext('hia_migrations'))");
    for (const [name, secret] of [
      ['hia_app', appPassword],
      ['hia_web', webPassword],
    ] as const) {
      const role = await client.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [name]);
      if (role.rowCount) continue;
      const escaped = secret.replace(/'/g, "''");
      await client.query(
        `CREATE ROLE ${name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped}'`,
      );
    }
    await client.query(`REVOKE ALL ON DATABASE hia FROM PUBLIC;
      GRANT CONNECT ON DATABASE hia TO hia_app, hia_web;
      CREATE SCHEMA IF NOT EXISTS hia AUTHORIZATION hia_admin;
      REVOKE ALL ON SCHEMA hia FROM PUBLIC;
      GRANT USAGE ON SCHEMA hia TO hia_app, hia_web;
      REVOKE CREATE ON SCHEMA public FROM PUBLIC;
      CREATE TABLE IF NOT EXISTS hia.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());`);
    const { rows } = await client.query('SELECT version FROM hia.schema_migrations'),
      applied = new Set(rows.map(({ version }) => version as number));
    for (const [index, change] of MIGRATIONS.entries()) {
      if (applied.has(index + 1)) continue;
      await client.query(change);
      await client.query('INSERT INTO hia.schema_migrations(version) VALUES ($1)', [index + 1]);
    }
    // The application can add and count quarantined messages but cannot read their content.
    await client.query(
      `GRANT INSERT, SELECT (delivery_sha256, reason, quarantined_at) ON hia.quarantined_messages TO hia_app`,
    );
    // Assessments can only be created as running, and recorded results and registrations cannot be changed.
    await client.query(`GRANT SELECT, INSERT ON hia.honeypot_instances, hia.assessment_check_results TO hia_app;
      GRANT SELECT, INSERT (assessment_id, instance_id, expires_at), UPDATE (state, completed_at, overall_result) ON hia.assessments TO hia_app`);
    await client.query(
      'GRANT SELECT, INSERT (request_id, instance_id, expires_at), UPDATE (state, assessment_id) ON hia.assessment_requests TO hia_app',
    );
    // The database sets a label's start, so the application cannot label events that already happened.
    await client.query(
      `GRANT SELECT, INSERT (activity_id, purpose, instance_id, assessment_id, marker, source_ip, ends_at) ON hia.test_activities TO hia_app`,
    );
    await client.query(`GRANT SELECT ON hia.analysis_configuration TO hia_app;
      GRANT SELECT, INSERT ON hia.analysis_events TO hia_app;
      GRANT SELECT, INSERT ON hia.analysis_streams TO hia_app;
      GRANT UPDATE (last_seen, alert_active) ON hia.analysis_streams TO hia_app;
      GRANT UPDATE (analysis_pending) ON hia.normalized_events TO hia_app`);
    await client.query(
      'GRANT SELECT, INSERT ON hia.detection_rule_settings, hia.detection_alerts, hia.detection_alert_evidence TO hia_app',
    );
    await client.query(
      'GRANT SELECT, INSERT ON hia.raw_events, hia.normalized_events, hia.normalization_failures TO hia_app',
    );
    // The only way to delete an event. It reads the setting itself and keeps events that support an alert or still wait for analysis,
    // so that neither the worker nor the website can choose which events disappear. The lock keeps an event from becoming evidence meanwhile.
    await client.query(`CREATE OR REPLACE FUNCTION hia.delete_old_events(batch integer) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      DECLARE days integer; old uuid[];
      BEGIN
        IF batch IS NULL OR batch NOT BETWEEN 1 AND 5000 THEN RAISE EXCEPTION 'Invalid batch'; END IF;
        PERFORM pg_advisory_xact_lock(hashtext('hia_automatic_analysis'));
        SELECT keep_days INTO days FROM hia.retention_settings ORDER BY created_at DESC, revision_id DESC LIMIT 1;
        IF days IS NULL THEN RETURN 0; END IF;
        SELECT array_agg(id) INTO old FROM (SELECT r.publication_id AS id FROM hia.raw_events r WHERE r.received_at < clock_timestamp() - make_interval(days => days)
          AND NOT EXISTS (SELECT 1 FROM hia.detection_alert_evidence e WHERE e.raw_event_id = r.publication_id)
          AND NOT EXISTS (SELECT 1 FROM hia.normalized_events n WHERE n.raw_event_id = r.publication_id AND n.analysis_pending) ORDER BY r.received_at LIMIT batch) x;
        IF old IS NULL THEN RETURN 0; END IF;
        DELETE FROM hia.analysis_events WHERE raw_event_id = ANY(old);
        DELETE FROM hia.normalization_failures WHERE raw_event_id = ANY(old);
        DELETE FROM hia.normalized_events WHERE raw_event_id = ANY(old);
        DELETE FROM hia.raw_events WHERE publication_id = ANY(old);
        RETURN cardinality(old);
      END $$;
      REVOKE ALL ON FUNCTION hia.delete_old_events(integer) FROM PUBLIC;
      GRANT EXECUTE ON FUNCTION hia.delete_old_events(integer) TO hia_app;
      GRANT SELECT ON hia.retention_settings TO hia_app;
      GRANT SELECT, INSERT (run_id, revision_id, keep_days), UPDATE (finished_at, deleted_count) ON hia.retention_runs TO hia_app;
      GRANT SELECT, UPDATE (state, claimed_at, finished_at, reason) ON hia.honeypot_operations TO hia_app;
      GRANT UPDATE (removed_at) ON hia.honeypot_instances TO hia_app`);
    await addMissingRules(client);
    // The web role reads results, records requests, rule revisions and the deletion setting, and manages sessions. It cannot add or change users,
    // events, alerts or assessments, and the ingestion and worker role cannot read users or sessions.
    await client.query(`ALTER ROLE hia_web CONNECTION LIMIT 6;
      ALTER ROLE hia_web SET statement_timeout = '10s';
      GRANT SELECT ON hia.raw_events, hia.normalized_events, hia.detection_rule_settings, hia.detection_alerts, hia.detection_alert_evidence, hia.test_activities,
        hia.honeypot_instances, hia.assessments, hia.assessment_check_results, hia.assessment_requests, hia.web_users, hia.web_sessions TO hia_web;
      GRANT INSERT (revision_id, rule_key, enabled, threshold, window_seconds) ON hia.detection_rule_settings TO hia_web;
      GRANT INSERT (request_id, instance_id, expires_at), UPDATE (state) ON hia.assessment_requests TO hia_web;
      GRANT SELECT, INSERT (operation_id, instance_id, action, template, name, expires_at), UPDATE (state) ON hia.honeypot_operations TO hia_web;
      GRANT SELECT, INSERT (revision_id, keep_days) ON hia.retention_settings TO hia_web;
      GRANT SELECT ON hia.retention_runs TO hia_web;
      GRANT INSERT (token_sha256, user_id, expires_at), UPDATE (last_seen_at), DELETE ON hia.web_sessions TO hia_web`);
    await client.query('COMMIT');
    console.log('Database migrations complete.');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    await client.end();
  }
}
migrate().catch(() => {
  console.error('Database migration failed.');
  process.exitCode = 1;
});
