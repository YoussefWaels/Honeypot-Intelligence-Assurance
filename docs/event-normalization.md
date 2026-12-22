# Event normalization foundation (Stage 6.1)

The common event model is defined and validated in `backend/src/modules/normalization/model.ts`. It includes the raw publication UUID, authenticated instance ID and honeypot type, original event type, category, canonical occurrence and receipt times, original timestamp, source and destination IP addresses and ports, protocol, session ID, message and JSON source attributes. Categories are `connection`, `authentication`, `command`, `file activity`, `service interaction` and `other`. Unavailable source fields are explicit nulls; attributes is an object, empty if none are available. Canonical timestamps use UTC ISO 8601 with milliseconds. The original timestamp string is preserved separately; do not infer occurrence from receipt or assume an unknown timezone. IPs are host addresses and ports range from 0 through 65535.

`EventAdapter` consumes a raw envelope and returns a discriminated `normalized`, `malformed` or `unsupported` outcome. Adapters must derive attribution and receipt time from the authenticated envelope, never payload claims, and validate successful results against the common schema. Reasons should be safe diagnostic codes or descriptions, not raw payloads or credentials. Source-specific parsing and worker integration are deliberately deferred. Analysis should consume common events rather than adapter-specific input.

Migration 2 creates `hia.normalized_events` transactionally under the existing advisory lock and migration ledger. Its primary key is also a foreign key to the raw publication UUID, so one raw record has at most one normalized row and a raw record cannot be removed while referenced. Instance ID, honeypot type and receipt time are obtained by joining `hia.raw_events`; this avoids divergent copies of trusted attribution. The raw payload remains untouched. PostgreSQL stores canonical times as `timestamptz`, host addresses as `inet`, and source attributes as JSONB. The application role receives only SELECT and INSERT on the new table; it cannot update or delete either event table. Repeat processing must handle the primary-key conflict; no persistence integration is implemented in this stage. Separate publication IDs remain separate even if their contents match.

Validation on the Stage 6.1 branch: 83 backend tests passed, typecheck and build passed. The migration ran twice against the existing healthy PostgreSQL service. Application-role verification checked synthetic inserts, duplicate and foreign-key rejection, category and attributes constraints, and update/delete denial within a rolled-back transaction. No collector offsets or volumes were reset. The migration was applied to the local database; no raw records were changed by it.

The named SRS and Integration Design documents were not present in this repository; alignment should be reviewed against those documents when available. Future stages must decide source-specific timestamp interpretation, mapping and error handling, attribute sensitivity and retention, and how to detect conflicting reprocessing outcomes. These decisions must not invent missing source information or rely on payload similarity for cross-publication deduplication.

## Cowrie adapter (Stage 6.2)

`CowrieAdapter` parses the original raw JSON string independently of the worker. Its explicit event IDs are based on the pinned Cowrie 3.1.12 image's `cowrie/core/eventids.py`, event implementations and bundled synthetic `test_ocsf.py` fixtures. The existing lab verification independently confirms connect, close, successful and failed login, session and protocol fields. Supported mappings are:

| Category | Cowrie event IDs |
| --- | --- |
| connection | `cowrie.session.connect`, `cowrie.session.closed` |
| authentication | `cowrie.login.success`, `cowrie.login.failed` |
| command | `cowrie.command.input`, `cowrie.command.failed`, `cowrie.command.success`, `cowrie.command.chpasswd` |
| file activity | `cowrie.session.file_download`, `cowrie.session.file_download.failed`, `cowrie.session.file_upload` |
| service interaction | `cowrie.client.fingerprint`, `cowrie.client.kex`, `cowrie.client.kex_unexpected`, `cowrie.client.malformed_packet`, `cowrie.client.size`, `cowrie.client.var`, `cowrie.client.version` |
| other | Any other valid nonempty event ID, including future Cowrie types |

The adapter uses `timestamp`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `session` and `message` only when supplied, and does not fill absent endpoints from another event. UTC timestamps are converted to milliseconds (sub-millisecond precision is truncated) while the exact original timestamp remains available. Timestamp strings require an explicit UTC designator or offset; unzoned and invalid timestamps are malformed rather than guessed. Missing or null timestamps stay null. An event ID is required; invalid known field types, addresses, ports, timestamps, JSON or envelope fields return the fixed `invalid_cowrie_event` reason. A non-Cowrie authenticated source returns `unsupported_source`. No outcome reason contains event data.

The complete parsed source object is retained in `attributes`, including untrusted identity claims; only the envelope supplies canonical instance ID, type and receipt time. Attributes and messages can contain captured credentials, commands or other sensitive content and need the same access and retention protections as raw evidence; do not log outcomes or normalized records indiscriminately. The original raw record remains the authoritative evidence. This adapter neither persists nor processes live events. Source timestamp interpretation beyond explicitly zoned ISO strings, and downstream attribute access and retention policy, remain future decisions.

Validation: focused Cowrie and common-model tests passed (36 tests); TypeScript typecheck passed. Database integration tests were not rerun because the database was unchanged.

## OpenCanary adapter (Stage 6.3)

`OpenCanaryAdapter` is independent of the Cowrie adapter and does not run in the worker. The pinned OpenCanary 0.9.10 `logger.py`, HTTP and FTP modules, laboratory configuration and Stage 3.2 verifier support these explicit mappings:

| Log type | Meaning | Category | Protocol |
| --- | --- | --- | --- |
| 2000 | FTP login attempt | authentication | ftp |
| 2001 | FTP authentication initiated | authentication | ftp |
| 3000 | HTTP GET | service interaction | http |
| 3001 | HTTP login attempt | authentication | http |
| 3002 | HTTP unimplemented method | service interaction | http |
| 3003 | HTTP redirect request | service interaction | http |
| Other nonnegative integer | Unknown or other event, including startup 1001 | other | null |

Only HTTP and FTP are configured in this lab. Protocol is derived from these explicit source event definitions, not a port number. The original numeric `logtype` is represented as a decimal string in the common model and retained as a number in attributes. Unknown types are not classified by numeric ranges. No command, file-activity or connection category is inferred for these configured event types. The configured FTP authentication-initiated and HTTP unimplemented-method logs are disabled, but their event semantics are defined in the installed source.

The pinned logger generates `utc_time` using `datetime.utcnow()` in `YYYY-MM-DD HH:MM:SS.ffffff` format; this field is interpreted as UTC and converted to the common millisecond format, with its original microseconds retained in `originalTimestamp` and attributes. The logger independently generates `local_time` using UTC and `local_time_adjusted` using local time. The latter has no offset, and the adapter does not infer a timezone from it. If `utc_time` is absent, occurrence is null and the available local timestamp is preserved as original evidence; receipt remains the separately authenticated ingestion receipt time. There is no occurrence-time receipt fallback in the existing common model. A present invalid `utc_time` is malformed. This interpretation is tied to the inspected 0.9.10 logger; other versions and custom producers require review.

`src_host`, `dst_host`, `src_port` and `dst_port` are mapped where present. The logger's empty host and -1 port placeholders mean null; invalid addresses or other out-of-range ports are rejected. A known startup event's `logdata.msg.logdata` string becomes the message; other service details remain in attributes. No session identifier is defined for these observed events, so it remains null. Authenticated instance ID, type, raw UUID and receipt time come from the envelope, not the source's `node_id`. The complete parsed object, including all timestamps and potentially sensitive `logdata`, remains in attributes. Raw records remain authoritative; protect normalized attributes and messages as sensitive evidence. Malformed inputs and non-OpenCanary sources return fixed, payload-free reasons. No output logs are produced.

Validation: focused OpenCanary, Cowrie and common-model tests passed (60 tests), followed by TypeScript typecheck. Database and infrastructure tests were not repeated because those components were unchanged. Timestamp semantics and event definitions were inspected from the installed pinned image without reading captured logs. The handling of alternate OpenCanary versions, unzoned-only events, non-IP host values, and downstream access and retention remains for future design.

## Processing and backfill (Stage 6.4)

The worker selects Cowrie or OpenCanary using the authenticated envelope's `sourceType`. For each delivery the processing store starts one PostgreSQL transaction, takes a transaction-scoped advisory lock derived from the publication UUID, inserts or verifies the immutable raw envelope, and checks for an existing outcome. It then inserts either a normalized row or a durable failure row before committing. Only after commit does the worker acknowledge RabbitMQ. A commit that succeeds but whose response is lost is safe to retry: the same UUID is checked against the complete raw envelope and an existing outcome is reused. Different publication UUIDs remain distinct even when their payloads match. Advisory-lock hash collisions only serialize unrelated records. Raw event text and metadata are not modified.

Migration 3 adds `hia.normalization_failures`, keyed and foreign-keyed to the raw publication UUID. It records only fixed outcome and reason values, never source content. Malformed source JSON and semantically invalid source records receive a `malformed` outcome; unknown authenticated source types receive `unsupported`. PostgreSQL data-value errors while inserting normalized content (including JSON strings containing U+0000) are rolled back to a savepoint and recorded as `unpersistable_normalized_event`, with raw evidence retained. A failure to record that outcome rolls back the transaction and retains the delivery. The app role has SELECT and INSERT only, with no UPDATE or DELETE on these tables. Existing normalized rows are recognized as outcomes. Outcomes are terminal in this stage; future policy is needed for safely reprocessing them after adapter changes.

Invalid RabbitMQ envelopes or message IDs and conflicting publication UUIDs remain unacknowledged and pause the worker for operator intervention. A raw envelope whose text itself PostgreSQL cannot store, persistent database permissions/configuration errors, or other unclassified failures remain unacknowledged in bounded exponential retry; these can block the prefetch-one consumer. Retry delays grow from 5 to 30 seconds, with no fixed retry count. The readiness endpoint reports unavailable while backoff or paused, and checks access to all three event tables; liveness remains independent. Malformed outcomes continue to the next delivery once committed. These checks do not prove end-to-end delivery or database write capability. Publisher confirms, transport and collector buffering are unchanged.

Apply the additive migration with the existing operator migration procedure before deploying the new worker image. Migration 3 was applied and repeated on the local PostgreSQL database during Stage 6.4; the already running worker was not recreated or updated. Building the verification image changes the local image tag, so a later worker recreation will use the newly built image. No collector offsets, queues or volumes were reset.

For historical records, after applying migration 3 and building the backend image, run a single bounded batch from the repository root:

```powershell
docker compose -f infrastructure/compose.yaml --profile worker run --rm --no-deps -e NORMALIZATION_BATCH_SIZE=50 --entrypoint node raw-event-worker dist/modules/normalization/backfill.js
```

Repeat until the reported scanned count is zero. The batch size defaults to 50 and must be 1?100. Optionally add `-e NORMALIZATION_SOURCE_ID=<source-id>` before `--entrypoint` to limit a batch to one authenticated instance. Each batch selects only raw records lacking either outcome and uses the same per-record transaction and lock as the live worker. Concurrent processing can make the reported scanned count include records completed by another process; repeating is safe. Errors stop the batch and return a nonzero exit code; rerun after correcting the cause. Backfill is operator-invoked and is not scheduled automatically. Without a source filter it processes all pending history, including any controlled laboratory events.

Historical raw records have no universal test-data label. Stage 5 verification documents controlled windows and synthetic source IDs; use those existing markers and records when excluding test events from operational statistics. Backfill does not relabel events or establish operational counts. Sensitive raw records, normalized attributes and messages require the same access and retention controls.

Validation: backend suite 140 tests, typecheck, build and affected Compose configuration passed. Migration 3 ran twice successfully. A synthetic PostgreSQL verification, rolled back in full, covered both adapters, raw preservation, duplicate and conflicting IDs, malformed events followed by valid events through the consumer handler, unsupported sources, a simulated interruption and retry, unpersistable normalized JSON, bounded historical processing and application-role update/delete denial. Consumer tests separately cover acknowledgment gating and transient database retry. No real broker delivery or worker recreation was used for this stage's integration check.
