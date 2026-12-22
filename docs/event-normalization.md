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
