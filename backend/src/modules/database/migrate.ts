import { readFileSync } from 'node:fs';
import pg from 'pg';
import { addMissingRules } from '../intelligence/detection.js';

// Explicit operator command: this credential is never mounted into the application service.
async function migrate(): Promise<void> {
  const password = readFileSync('/run/postgres/password', 'utf8').trim();
  const appPassword = readFileSync('/run/postgres/app-password', 'utf8').trim();
  const webPassword = readFileSync('/run/postgres/web-password', 'utf8').trim();
  if (!password || !appPassword || !webPassword) throw new Error('Missing database credential');
  const client = new pg.Client({ host: 'postgres', port: 5432, database: 'hia', user: 'hia_admin', password, connectionTimeoutMillis: 5000 });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(hashtext('hia_migrations'))");
    for (const [name, secret] of [['hia_app', appPassword], ['hia_web', webPassword]] as const) {
      const role = await client.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [name]);
      if (role.rowCount) continue;
      const escaped = secret.replace(/'/g, "''");
      await client.query(`CREATE ROLE ${name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped}'`);
    }
    await client.query(`REVOKE ALL ON DATABASE hia FROM PUBLIC;
      GRANT CONNECT ON DATABASE hia TO hia_app, hia_web;
      CREATE SCHEMA IF NOT EXISTS hia AUTHORIZATION hia_admin;
      REVOKE ALL ON SCHEMA hia FROM PUBLIC;
      GRANT USAGE ON SCHEMA hia TO hia_app, hia_web;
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
    const intelligence = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 4');
    if (!intelligence.rowCount) {
      await client.query(`CREATE TABLE hia.detection_rule_settings (
        revision_id uuid PRIMARY KEY,
        rule_key text NOT NULL CHECK (rule_key = 'repeated_failed_authentication'),
        enabled boolean NOT NULL,
        threshold integer NOT NULL CHECK (threshold BETWEEN 2 AND 100),
        window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      INSERT INTO hia.detection_rule_settings (revision_id, rule_key, enabled, threshold, window_seconds)
        VALUES ('00000000-0000-4000-8000-000000000001', 'repeated_failed_authentication', true, 5, 60);
      CREATE TABLE hia.detection_alerts (
        alert_id uuid PRIMARY KEY,
        rule_revision_id uuid NOT NULL REFERENCES hia.detection_rule_settings(revision_id),
        rule_key text NOT NULL CHECK (rule_key = 'repeated_failed_authentication'),
        scope text NOT NULL CHECK (scope IN ('all', 'exclude-known-test')),
        threshold integer NOT NULL CHECK (threshold BETWEEN 2 AND 100),
        window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
        severity text NOT NULL CHECK (severity = 'medium'),
        detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        observed_from timestamptz NOT NULL, observed_to timestamptz NOT NULL CHECK (observed_to >= observed_from),
        source_id text NOT NULL CHECK (length(source_id) > 0),
        honeypot_type text NOT NULL CHECK (honeypot_type = 'cowrie'),
        source_ip inet NOT NULL CHECK (masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END),
        evidence_ids uuid[] NOT NULL CHECK (cardinality(evidence_ids) = threshold AND array_position(evidence_ids, NULL) IS NULL),
        description text NOT NULL,
        UNIQUE (rule_key, scope, threshold, window_seconds, evidence_ids)
      );
      CREATE TABLE hia.detection_alert_evidence (
        alert_id uuid NOT NULL REFERENCES hia.detection_alerts(alert_id),
        raw_event_id uuid NOT NULL REFERENCES hia.normalized_events(raw_event_id),
        position integer NOT NULL CHECK (position >= 1),
        PRIMARY KEY (alert_id, raw_event_id), UNIQUE (alert_id, position)
      );
      INSERT INTO hia.schema_migrations(version) VALUES (4);`);
    }
    const automation = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 5');
    if (!automation.rowCount) {
      await client.query(`ALTER TABLE hia.normalized_events ADD COLUMN analysis_pending boolean, ADD COLUMN analysis_queued_at timestamptz;
      ALTER TABLE hia.normalized_events ALTER COLUMN analysis_pending SET DEFAULT true, ALTER COLUMN analysis_queued_at SET DEFAULT clock_timestamp();
      CREATE INDEX normalized_analysis_pending_idx ON hia.normalized_events (analysis_queued_at, raw_event_id) WHERE analysis_pending = true;
      CREATE TABLE hia.analysis_configuration (
        name text PRIMARY KEY CHECK (name = 'automatic'),
        activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        scope text NOT NULL CHECK (scope = 'exclude-known-test')
      );
      INSERT INTO hia.analysis_configuration(name, scope) VALUES ('automatic', 'exclude-known-test');
      CREATE TABLE hia.analysis_events (
        raw_event_id uuid PRIMARY KEY REFERENCES hia.normalized_events(raw_event_id),
        rule_revision_id uuid NOT NULL REFERENCES hia.detection_rule_settings(revision_id),
        source_id text NOT NULL, source_ip inet NOT NULL, analysis_time timestamptz NOT NULL
      );
      CREATE INDEX analysis_events_stream_idx ON hia.analysis_events (rule_revision_id, source_id, source_ip, analysis_time DESC, raw_event_id DESC);
      CREATE TABLE hia.analysis_streams (
        rule_revision_id uuid NOT NULL REFERENCES hia.detection_rule_settings(revision_id),
        source_id text NOT NULL, source_ip inet NOT NULL,
        last_seen timestamptz NOT NULL, alert_active boolean NOT NULL,
        PRIMARY KEY(rule_revision_id, source_id, source_ip)
      );
      INSERT INTO hia.schema_migrations(version) VALUES (5);`);
    }
    const quarantine = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 6');
    if (!quarantine.rowCount) {
      await client.query(`CREATE TABLE hia.quarantined_messages (
        delivery_sha256 bytea PRIMARY KEY CHECK (length(delivery_sha256) = 32),
        reason text NOT NULL CHECK (reason IN ('invalid_envelope', 'publication_conflict', 'unpersistable_envelope')),
        quarantined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        message_id text, event_id text, source_id text, source_type text,
        content bytea NOT NULL
      );
      INSERT INTO hia.schema_migrations(version) VALUES (6);`);
    }
    // The application can add and count quarantined messages but cannot read their content.
    await client.query(`GRANT INSERT, SELECT (delivery_sha256, reason, quarantined_at) ON hia.quarantined_messages TO hia_app`);
    const assurance = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 7');
    if (!assurance.rowCount) {
      await client.query(`CREATE TABLE hia.honeypot_instances (
        instance_id text PRIMARY KEY CHECK (instance_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
        honeypot_type text NOT NULL CHECK (honeypot_type IN ('cowrie', 'opencanary')),
        management_mode text NOT NULL CHECK (management_mode IN ('managed', 'external')),
        source_id text NOT NULL UNIQUE CHECK (source_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
        connection jsonb NOT NULL CHECK (jsonb_typeof(connection) = 'object'),
        expected_services jsonb NOT NULL CHECK (jsonb_typeof(expected_services) = 'array'),
        registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE hia.assessments (
        assessment_id uuid PRIMARY KEY,
        instance_id text NOT NULL REFERENCES hia.honeypot_instances(instance_id),
        started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        expires_at timestamptz NOT NULL,
        completed_at timestamptz CHECK (completed_at >= started_at),
        state text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'completed', 'interrupted')),
        overall_result text CHECK (overall_result IN ('Passed', 'Failed', 'Warning', 'Not Assessed')),
        CHECK ((state = 'completed') = (completed_at IS NOT NULL)),
        CHECK ((state = 'completed') = (overall_result IS NOT NULL))
      );
      CREATE INDEX assessments_instance_idx ON hia.assessments (instance_id, started_at DESC);
      CREATE TABLE hia.assessment_check_results (
        assessment_id uuid NOT NULL REFERENCES hia.assessments(assessment_id),
        check_id text NOT NULL CHECK (length(check_id) BETWEEN 1 AND 100),
        category text NOT NULL CHECK (category IN ('health', 'configuration', 'network', 'pipeline')),
        status text NOT NULL CHECK (status IN ('Passed', 'Failed', 'Warning', 'Not Assessed')),
        started_at timestamptz NOT NULL,
        ended_at timestamptz NOT NULL CHECK (ended_at >= started_at),
        evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
        recommendation text,
        PRIMARY KEY (assessment_id, check_id)
      );
      INSERT INTO hia.schema_migrations(version) VALUES (7);`);
    }
    // Assessments can only be created as running, and recorded results and registrations cannot be changed.
    await client.query(`GRANT SELECT, INSERT ON hia.honeypot_instances, hia.assessment_check_results TO hia_app;
      GRANT SELECT, INSERT (assessment_id, instance_id, expires_at), UPDATE (state, completed_at, overall_result) ON hia.assessments TO hia_app`);
    const activities = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 8');
    if (!activities.rowCount) {
      // Session IDs are indexed by hash because a B-tree entry has a size limit that untrusted text could exceed.
      await client.query(`ALTER TABLE hia.assessments ADD UNIQUE (assessment_id, instance_id);
      CREATE TABLE hia.test_activities (
        activity_id uuid PRIMARY KEY,
        purpose text NOT NULL CHECK (purpose IN ('service-probe', 'controlled-interaction', 'experiment')),
        instance_id text NOT NULL REFERENCES hia.honeypot_instances(instance_id),
        assessment_id uuid,
        marker text UNIQUE CHECK (marker ~ '^hia-test-[0-9a-f]{32}$'),
        source_ip inet CHECK (masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END),
        starts_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        ends_at timestamptz NOT NULL,
        recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        CHECK (ends_at > starts_at AND ends_at <= starts_at + interval '10 minutes'),
        CHECK (num_nonnulls(marker, source_ip) = 1),
        CHECK (purpose = 'experiment' OR assessment_id IS NOT NULL),
        FOREIGN KEY (assessment_id, instance_id) REFERENCES hia.assessments(assessment_id, instance_id)
      );
      CREATE INDEX test_activities_instance_idx ON hia.test_activities (instance_id, starts_at);
      CREATE INDEX normalized_events_session_idx ON hia.normalized_events USING hash (session_id);
      INSERT INTO hia.test_activities (activity_id, purpose, instance_id, assessment_id, source_ip, starts_at, ends_at)
        SELECT gen_random_uuid(), 'service-probe', a.instance_id, a.assessment_id, (c.evidence->>'probeAddress')::inet,
          (c.evidence->>'probeStartedAt')::timestamptz - interval '1 second', (c.evidence->>'probeEndedAt')::timestamptz + interval '1 second'
        FROM hia.assessment_check_results c JOIN hia.assessments a USING (assessment_id)
        WHERE c.check_id = 'health.expected-services' AND c.evidence->>'probeAddress' ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'
          AND (c.evidence->>'probeEndedAt')::timestamptz - (c.evidence->>'probeStartedAt')::timestamptz BETWEEN interval '0' AND interval '9 minutes';
      INSERT INTO hia.schema_migrations(version) VALUES (8);`);
    }
    const requests = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 9');
    if (!requests.rowCount) {
      await client.query(`UPDATE hia.assessments SET state = 'interrupted' WHERE state = 'running' AND clock_timestamp() >= expires_at;
      CREATE UNIQUE INDEX assessments_one_running_idx ON hia.assessments (instance_id) WHERE state = 'running';
      CREATE TABLE hia.assessment_requests (
        request_id uuid PRIMARY KEY,
        instance_id text NOT NULL REFERENCES hia.honeypot_instances(instance_id),
        requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        expires_at timestamptz NOT NULL,
        state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'claimed', 'expired')),
        assessment_id uuid UNIQUE,
        CHECK (expires_at > requested_at),
        CHECK ((state = 'claimed') = (assessment_id IS NOT NULL)),
        FOREIGN KEY (assessment_id, instance_id) REFERENCES hia.assessments(assessment_id, instance_id)
      );
      CREATE UNIQUE INDEX assessment_requests_one_pending_idx ON hia.assessment_requests (instance_id) WHERE state = 'pending';
      INSERT INTO hia.schema_migrations(version) VALUES (9);`);
    }
    await client.query('GRANT SELECT, INSERT (request_id, instance_id, expires_at), UPDATE (state, assessment_id) ON hia.assessment_requests TO hia_app');
    // The database sets a label's start, so the application cannot label events that already happened.
    await client.query(`GRANT SELECT, INSERT (activity_id, purpose, instance_id, assessment_id, marker, source_ip, ends_at) ON hia.test_activities TO hia_app`);
    await client.query(`GRANT SELECT ON hia.analysis_configuration TO hia_app;
      GRANT SELECT, INSERT ON hia.analysis_events TO hia_app;
      GRANT SELECT, INSERT ON hia.analysis_streams TO hia_app;
      GRANT UPDATE (last_seen, alert_active) ON hia.analysis_streams TO hia_app;
      GRANT UPDATE (analysis_pending) ON hia.normalized_events TO hia_app`);
    await client.query('GRANT SELECT, INSERT ON hia.detection_rule_settings, hia.detection_alerts, hia.detection_alert_evidence TO hia_app');
    await client.query('GRANT SELECT, INSERT ON hia.raw_events, hia.normalized_events, hia.normalization_failures TO hia_app');
    const web = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 10');
    if (!web.rowCount) {
      await client.query(`CREATE TABLE hia.web_users (
        user_id uuid PRIMARY KEY,
        username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
        password_hash text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
        role text NOT NULL CHECK (role = 'administrator'),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE hia.web_sessions (
        token_sha256 bytea PRIMARY KEY CHECK (length(token_sha256) = 32),
        user_id uuid NOT NULL REFERENCES hia.web_users(user_id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
      );
      CREATE INDEX web_sessions_user_idx ON hia.web_sessions (user_id);
      INSERT INTO hia.schema_migrations(version) VALUES (10);`);
    }
    const engine = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 11');
    if (!engine.rowCount) {
      // Rules live in the code, so the database checks the form of a key but not its name. One event can now count for several rules.
      // An alert can have one event as evidence, and one more than the threshold if a sequence raised it.
      await client.query(`ALTER TABLE hia.detection_rule_settings DROP CONSTRAINT detection_rule_settings_rule_key_check, DROP CONSTRAINT detection_rule_settings_threshold_check,
        ADD CONSTRAINT detection_rule_settings_rule_key_check CHECK (rule_key ~ '^[a-z][a-z0-9_]{2,63}$'),
        ADD CONSTRAINT detection_rule_settings_threshold_check CHECK (threshold BETWEEN 1 AND 100);
      ALTER TABLE hia.detection_alerts DROP CONSTRAINT detection_alerts_rule_key_check, DROP CONSTRAINT detection_alerts_threshold_check, DROP CONSTRAINT detection_alerts_severity_check,
        DROP CONSTRAINT detection_alerts_honeypot_type_check, DROP CONSTRAINT detection_alerts_check1,
        ADD CONSTRAINT detection_alerts_rule_key_check CHECK (rule_key ~ '^[a-z][a-z0-9_]{2,63}$'),
        ADD CONSTRAINT detection_alerts_threshold_check CHECK (threshold BETWEEN 1 AND 100),
        ADD CONSTRAINT detection_alerts_severity_check CHECK (severity IN ('low', 'medium', 'high')),
        ADD CONSTRAINT detection_alerts_honeypot_type_check CHECK (honeypot_type IN ('cowrie', 'opencanary')),
        ADD CONSTRAINT detection_alerts_evidence_check CHECK (cardinality(evidence_ids) BETWEEN threshold AND threshold + 1 AND array_position(evidence_ids, NULL) IS NULL);
      ALTER TABLE hia.analysis_events DROP CONSTRAINT analysis_events_pkey, ADD PRIMARY KEY (raw_event_id, rule_revision_id),
        ADD COLUMN step smallint NOT NULL DEFAULT 2 CHECK (step IN (1, 2)), ADD COLUMN value_sha256 bytea CHECK (length(value_sha256) = 32);
      INSERT INTO hia.schema_migrations(version) VALUES (11);`);
    }
    const management = await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 12');
    if (!management.rowCount) {
      await client.query(`ALTER TABLE hia.honeypot_instances ADD COLUMN template text CHECK (template ~ '^[a-z][a-z-]{2,30}$'), ADD COLUMN removed_at timestamptz;
      CREATE TABLE hia.honeypot_operations (
        operation_id uuid PRIMARY KEY,
        instance_id text NOT NULL CHECK (instance_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
        action text NOT NULL CHECK (action IN ('create', 'start', 'stop', 'restart', 'remove')),
        template text CHECK (template ~ '^[a-z][a-z-]{2,30}$'),
        name text CHECK (name ~ '^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,59}$'),
        requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        expires_at timestamptz NOT NULL,
        claimed_at timestamptz, finished_at timestamptz,
        state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'running', 'succeeded', 'failed', 'expired')),
        reason text CHECK (reason ~ '^[a-z_]{3,40}$'),
        CHECK (expires_at > requested_at),
        CHECK ((action = 'create') = (template IS NOT NULL) AND (action = 'create') = (name IS NOT NULL)),
        CHECK ((state IN ('running', 'succeeded', 'failed')) = (claimed_at IS NOT NULL)),
        CHECK ((state IN ('succeeded', 'failed')) = (finished_at IS NOT NULL)),
        CHECK ((state = 'failed') = (reason IS NOT NULL))
      );
      CREATE UNIQUE INDEX honeypot_operations_one_pending_idx ON hia.honeypot_operations (instance_id) WHERE state = 'pending';
      CREATE UNIQUE INDEX honeypot_operations_one_running_idx ON hia.honeypot_operations ((true)) WHERE state = 'running';
      CREATE INDEX honeypot_operations_requested_idx ON hia.honeypot_operations (instance_id, requested_at DESC);
      CREATE TABLE hia.retention_settings (
        revision_id uuid PRIMARY KEY,
        keep_days integer CHECK (keep_days IN (30, 90, 180, 365)),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      INSERT INTO hia.retention_settings (revision_id, keep_days) VALUES ('00000000-0000-4000-8000-000000000002', NULL);
      CREATE TABLE hia.retention_runs (
        run_id uuid PRIMARY KEY,
        revision_id uuid NOT NULL REFERENCES hia.retention_settings(revision_id),
        keep_days integer NOT NULL,
        started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        finished_at timestamptz,
        deleted_count integer NOT NULL DEFAULT 0 CHECK (deleted_count >= 0)
      );
      CREATE INDEX detection_alert_evidence_event_idx ON hia.detection_alert_evidence (raw_event_id);
      INSERT INTO hia.schema_migrations(version) VALUES (12);`);
    }
    if (!(await client.query('SELECT 1 FROM hia.schema_migrations WHERE version = 13')).rowCount) {
      // Events that are already stored keep a null key: their position in the log is unknown, so they are never treated as repeats.
      await client.query(`ALTER TABLE hia.raw_events ADD COLUMN log_key text CHECK (log_key ~ '^[0-9a-f]{64}$');
      CREATE UNIQUE INDEX raw_events_log_line_idx ON hia.raw_events (source_id, log_key) WHERE log_key IS NOT NULL;
      INSERT INTO hia.schema_migrations(version) VALUES (13);`);
    }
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
  } finally { await client.end(); }
}
migrate().catch(() => { console.error('Database migration failed.'); process.exitCode = 1; });
