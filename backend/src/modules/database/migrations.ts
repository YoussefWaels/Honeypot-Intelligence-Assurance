/**
 * Every change to the tables, in order. Each runs once, so one that was released is never edited: add another at the end.
 * Permissions are not here. migrate.ts grants them after every run.
 */
export const MIGRATIONS: readonly string[] = [
  // 1
  `CREATE TABLE hia.raw_events (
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
  CREATE INDEX raw_events_inserted_at_idx ON hia.raw_events (inserted_at);`,
  // 2
  `CREATE TABLE hia.normalized_events (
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
  );`,
  // 3
  `CREATE TABLE hia.normalization_failures (
    raw_event_id uuid PRIMARY KEY REFERENCES hia.raw_events(publication_id),
    outcome text NOT NULL CHECK (outcome IN ('malformed', 'unsupported')),
    reason text NOT NULL CHECK (reason IN ('invalid_cowrie_event', 'invalid_opencanary_event', 'unsupported_source', 'unpersistable_normalized_event')),
    recorded_at timestamptz NOT NULL DEFAULT now()
  );`,
  // 4
  `CREATE TABLE hia.detection_rule_settings (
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
  );`,
  // 5
  `ALTER TABLE hia.normalized_events ADD COLUMN analysis_pending boolean, ADD COLUMN analysis_queued_at timestamptz;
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
  );`,
  // 6
  `CREATE TABLE hia.quarantined_messages (
    delivery_sha256 bytea PRIMARY KEY CHECK (length(delivery_sha256) = 32),
    reason text NOT NULL CHECK (reason IN ('invalid_envelope', 'publication_conflict', 'unpersistable_envelope')),
    quarantined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    message_id text, event_id text, source_id text, source_type text,
    content bytea NOT NULL
  );`,
  // 7
  `CREATE TABLE hia.honeypot_instances (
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
  );`,
  // 8
  // Session IDs are indexed by hash because a B-tree entry has a size limit that untrusted text could exceed.
  `ALTER TABLE hia.assessments ADD UNIQUE (assessment_id, instance_id);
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
      AND (c.evidence->>'probeEndedAt')::timestamptz - (c.evidence->>'probeStartedAt')::timestamptz BETWEEN interval '0' AND interval '9 minutes';`,
  // 9
  `UPDATE hia.assessments SET state = 'interrupted' WHERE state = 'running' AND clock_timestamp() >= expires_at;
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
  CREATE UNIQUE INDEX assessment_requests_one_pending_idx ON hia.assessment_requests (instance_id) WHERE state = 'pending';`,
  // 10
  `CREATE TABLE hia.web_users (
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
  CREATE INDEX web_sessions_user_idx ON hia.web_sessions (user_id);`,
  // 11
  // Rules live in the code, so the database checks the form of a key but not its name. One event can now count for several rules.
  // An alert can have one event as evidence, and one more than the threshold if a sequence raised it.
  `ALTER TABLE hia.detection_rule_settings DROP CONSTRAINT detection_rule_settings_rule_key_check, DROP CONSTRAINT detection_rule_settings_threshold_check,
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
    ADD COLUMN step smallint NOT NULL DEFAULT 2 CHECK (step IN (1, 2)), ADD COLUMN value_sha256 bytea CHECK (length(value_sha256) = 32);`,
  // 12
  `ALTER TABLE hia.honeypot_instances ADD COLUMN template text CHECK (template ~ '^[a-z][a-z-]{2,30}$'), ADD COLUMN removed_at timestamptz;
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
  CREATE INDEX detection_alert_evidence_event_idx ON hia.detection_alert_evidence (raw_event_id);`,
  // 13
  // Events that are already stored keep a null key: their position in the log is unknown, so they are never treated as repeats.
  `ALTER TABLE hia.raw_events ADD COLUMN log_key text CHECK (log_key ~ '^[0-9a-f]{64}$');
  CREATE UNIQUE INDEX raw_events_log_line_idx ON hia.raw_events (source_id, log_key) WHERE log_key IS NOT NULL;`,
];
