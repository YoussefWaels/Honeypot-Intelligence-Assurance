# Backend event ingestion and durable messaging

The Express API receives raw honeypot event batches over authenticated HTTPS and publishes validated events to RabbitMQ. The isolated laboratory also permits a loopback HTTP listener for development.

## Endpoint contract

| Property | Value |
| --- | --- |
| Method and path | `POST /api/v1/ingestion/events` |
| Local URL | `http://127.0.0.1:3000/api/v1/ingestion/events` |
| Authentication | HTTP Basic, instance ID as username and its dedicated token as password |
| Authorization header limit | 1,024 characters |
| Content type | `application/json`, UTF-8, uncompressed |
| Request format | JSON array of record objects |
| Required record field | `raw_event`, a string containing syntactically valid JSON |
| Maximum request body | 8 MiB (8,388,608 bytes) |
| Batch size | One or more records, subject to the request byte limit |
| Maximum individual event | 256 KiB (262,144 bytes of decoded `raw_event` encoded as UTF-8) |

This format matches Fluent Bit's HTTP output with `Format json` and its Basic authentication options. See the [Fluent Bit HTTP output documentation](https://docs.fluentbit.io/manual/data-pipeline/outputs/http) and [JSON output formats](https://docs.fluentbit.io/manual/4.2/data-pipeline/outputs/output_formats).

### Request and accepted event

An example request body containing two synthetic laboratory events.

```json
[
  {"raw_event":" { \"eventid\": \"cowrie.session.connect\", \"timestamp\": \"2001-01-01T00:00:00Z\" } "},
  {"raw_event":"{\"eventid\":\"cowrie.session.closed\",\"timestamp\":\"2001-01-01T00:00:01Z\"}"}
]
```

The outer JSON array is checked for valid UTF-8 and parsed by Express within its body limit. Zod validates its envelope and each record separately. The `raw_event` string is checked for size and JSON validity, and the parsed inner value is discarded. The original decoded string, including whitespace, JSON field order, character escapes and the event's original timestamp, is passed unchanged to the sink. Cowrie normally produces JSON objects. The ingestion boundary accepts syntactically valid JSON text and leaves honeypot-specific semantic validation to a later processing stage.

For each accepted event the API constructs an internal `IngestedEvent` with these fields.

| Field | Origin |
| --- | --- |
| `sourceId` | Authenticated source ID from the server's registry |
| `sourceType` | Authenticated source's registered honeypot type |
| `receivedAt` | Server-generated UTC ISO 8601 receipt time after parsing the batch, shared by its records |
| `rawEvent` | Original `raw_event` string |

Extra outer record fields are ignored, including collector-added timestamps or claimed identity fields. Any identity-related properties within the original raw JSON remain part of that untrusted text. Neither the outer record nor the inner event can override the trusted source or receipt time.

### Responses

Successful processing of a well-formed batch returns HTTP 200 and a summary. Malformed records are rejected individually, using their zero-based array indexes. For example, a three-record batch with two accepted events and one invalid raw JSON string returns:

```json
{
  "accepted": 2,
  "rejected": [{"index": 1, "code": "invalid_json"}],
  "failed": []
}
```

`rejected` contains permanent per-record validation failures. `failed` contains valid records that the sink could not accept. A batch containing any sink failures returns HTTP 503 with the same summary shape. Processing continues independently across records, so a response with failures can report records that were already accepted.

| Per-record code | Meaning |
| --- | --- |
| `invalid_record` | Record is malformed or `raw_event` is missing or not a string |
| `invalid_json` | `raw_event` is not syntactically valid JSON |
| `event_too_large` | The original raw event exceeds its individual byte limit |
| `sink_unavailable` | The sink failed or its bounded capacity was exhausted |

A valid batch containing only malformed records receives HTTP 200 with `accepted: 0` and a rejection entry for each record. This allows the transport to acknowledge a processed batch containing permanent validation errors. A structurally invalid batch or authentication failure is rejected before record processing.

| HTTP status | Response error code or summary | Meaning |
| --- | --- | --- |
| 200 | Acceptance/rejection summary | Batch processed without sink failures |
| 400 | `invalid_json_body` | Invalid outer JSON body or invalid body framing |
| 400 | `invalid_batch` | Request is not a non-empty JSON array |
| 401 | `unauthorized` | Missing, malformed or invalid Basic credentials |
| 413 | `request_too_large` | Serialized request body exceeds the request limit |
| 415 | `unsupported_media_type` | Missing/unsupported content type, charset or content encoding |
| 503 | `ingestion_unavailable` | Authenticated request with no configured sink |
| 503 | `ingestion_busy` | Both bounded request slots are in use; retry the entire batch |
| 503 | `ingestion_timeout` | The overall deadline expired while receiving the request body |
| 503 | Acceptance/rejection/failure summary | One or more valid records could not be accepted by the sink |
| 500 | `internal_error` | Unexpected internal API error |

An individual error response is an object such as `{"error":"unauthorized"}`. Authentication failures return a Basic authentication challenge. Responses use fixed error codes and contain no raw event strings, credential values or exception details. Ingestion responses use `Cache-Control: no-store`.

## Source authentication and configuration

The API authenticates HTTP Basic credentials against a source registry, comparing the supplied token digest with the registered SHA-256 digest using Node.js `timingSafeEqual`. The registry rejects duplicate IDs and duplicate token digests. Generate a separate high-entropy token for each collector; keep tokens and registry files private and outside Git. An empty registry authorizes no source. Identity in the payload never overrides the authenticated source ID or type.

| Variable | Meaning |
| --- | --- |
| `INGESTION_SOURCES` | Optional JSON source registry; at most 128 entries and 65,536 characters. |
| `INGESTION_SOURCES_FILE` | Alternative file-based JSON registry; never set both sources variables. |
| `INGESTION_SINK` | `rabbitmq` or `disabled`; omitted means disabled. RabbitMQ ingestion requires a nonempty registry. |
| `RABBITMQ_HOST`, `RABBITMQ_USER`, `RABBITMQ_VHOST`, `RABBITMQ_PASSWORD_FILE` | All four are required together; the password is read from a private file. |
| `RABBITMQ_PORT` | Optional integer port, default 5672. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | Complete certificate and private key pair. Non-loopback ingestion requires TLS. |
| `HOST`, `PORT` | Listener interface and port; the default development listener is loopback. |

The old `laboratory` runtime sink and `INGESTION_LAB_REPORT` setting are no longer supported. The laboratory sink remains available as an isolated automated test double. Do not log registry values, raw event payloads, tokens or AMQP passwords. See the [Phase 4 deployment guide](../infrastructure/README.md#stage-43--durable-ingestion-sink) for credential generation and Compose commands.

## Durable envelope and delivery

The publisher wraps each accepted raw event in UTF-8 JSON:

| Field | Meaning |
| --- | --- |
| `version` | Envelope version, currently integer `1`. |
| `eventId` | UUID for this publication attempt, also used as the AMQP message ID. |
| `sourceId`, `sourceType` | Identity derived from authenticated collector credentials. |
| `receivedAt` | Server-generated UTC ISO timestamp for the batch. |
| `rawEvent` | Original decoded `raw_event` string, preserving its contents. |

A durable direct exchange `hia.raw.exchange` routes key `raw` to durable queue `hia.raw.events`. Messages are persistent and mandatory. A record is accepted only after a positive publisher confirmation and no return. The queue has a 64 MiB message-body cap and `reject-publish` overflow. Publisher capacity is bounded to 32 outstanding messages, with a five-second confirm timeout and automatic reconnection. The separate Stage 5.3 worker consumes this queue and stores envelopes in PostgreSQL.

The backend admits at most two ingestion requests at a time and starts at most 16 publications per request. A 60-second overall deadline starts before JSON body parsing, leaving a 15-second margin under the collectors' 75-second response timeout. The five-second confirmation timeout is shorter than both. The 8 MiB request-byte limit bounds body memory; there is no independent record-count limit. A real Fluent Bit test delivered 1,800 records in one request. Fluent Bit chunks have a soft rather than hard size limit. A valid collector request larger than 8 MiB receives 413, which the pinned Fluent Bit HTTP output treats as non-retryable. The project owner accepted this unresolved data-loss risk for the isolated, low-volume university MVP; loss-safe oversized-chunk handling and collection-gap reporting remain deferred reliability and assurance work. See the [risk assessment and follow-up](../infrastructure/stage-4.1-progress.md#isolated-mvp-risk-assessment).

When the deadline expires, the backend returns HTTP 503 with all unconfirmed or not-yet-submitted valid indices marked failed. If the client disconnects, it stops starting further publications as soon as the disconnect is observed. Already submitted messages may still be confirmed or routed after either event, so failure or disconnect remains an ambiguous outcome. If both request slots are occupied, a new authenticated request receives HTTP 503 without any publication.

When any valid record cannot be confirmed, the endpoint returns HTTP 503 and identifies failed indices while reporting records confirmed in the same request. A client retry can publish already-confirmed records again; a timeout or dropped connection can also leave a message queued despite the failure response. UUIDs are regenerated on retries and are not a stable idempotency key, so the worker recognizes [repeated log lines](#repeated-log-lines) instead. No unconditional lossless delivery guarantee is made.

Fluent Bit retries a failed chunk until it is delivered and retains up to 32 MiB per output buffer. Its waits are at most five seconds. A full buffer, a request the backend refuses permanently, oversized lines and log rotation can cause loss. The timeout margin does not eliminate ambiguous outcomes caused by network failure or backend overload. Persistent validation errors are reported in a successful batch response and are not queued. See the [recovery and capacity guide](../infrastructure/README.md#stage-44--recovery-and-capacity).

## Verification

Run `npm.cmd test`, `npm.cmd run typecheck`, and `npm.cmd run build` from `backend/`. The tests use synthetic fixtures and include a test double for the sink. The separate [live verification procedures](../infrastructure/README.md#stage-45--live-dual-honeypot-verification) exercise both honeypots, the actual collectors, HTTPS ingestion, the broker, restart persistence and network boundaries. The queue inspector must not run while the worker is consuming.

## Raw-event consumer (Stage 5.3)

The opt-in worker uses a separate `hia-consumer` identity with read access only to `hia.raw.events`, and the restricted PostgreSQL application role. It validates the envelope and AMQP message ID and persists the original raw-event string and trusted envelope fields. Its prefetch and processing concurrency are both one. A database insert uses PostgreSQL autocommit; only after that operation commits, or an identical publication UUID is already stored, does the worker acknowledge. A crash or connection loss before acknowledgment can redeliver; a repeated UUID is idempotent. Different publication UUIDs are retained, even with identical raw events, unless they carry the same [log line](#repeated-log-lines).

### Repeated log lines

A collector that gets no clear answer sends its batch again, and the backend publishes it under new UUIDs. To store each event once, both collectors add `log_offset`, the position at which the line starts in the honeypot's log (`Offset_Key` in the collector configuration). The backend passes it on as `logOffset`, and the worker stores a SHA-256 hash of position and text as `log_key`. A unique index on honeypot and `log_key` refuses a second copy. The worker logs that it recognized one, and acknowledges the message.

- **Equal events are kept.** An attacker who tries the same password twice causes two lines at two positions.
- **Log rotation.** Positions start again at 0 in a new log, but the honeypots write the time in every line, so the text differs.
- **No position.** Events from before migration 13, or with a missing or unusable `log_offset`, are stored without a key and never treated as repeats.

Apply migration 13 before starting the new worker. The older worker still works with the new database.

Database failures leave the delivery unacknowledged and retry after 5, 10, 20 and then at most 30 seconds. Broker reconnections wait five seconds. Invalid and conflicting messages are quarantined and do not block later events; see below.

Credentials, raw event contents and database error details are not logged. The database pool permits up to three connections by default (maximum five), with a 5-second connection timeout and 10-second query timeout. The worker is limited to 128 MiB and 0.25 CPU. See the [worker operating guide](../infrastructure/README.md#stage-53--rabbitmq-consumer-and-persistent-storage).

## Message quarantine

The worker sets aside a message it can never process, then continues with the next one (SRS DC-FR-07). Migration 6 adds `hia.quarantined_messages`, which stores the reason, time, any available identifiers and the exact original bytes:

| Reason | Meaning |
| --- | --- |
| `invalid_envelope` | Not valid UTF-8 JSON, a failed envelope check, or a message ID that differs from the event ID |
| `publication_conflict` | The publication UUID already belongs to a different stored event, which is left unchanged |
| `unpersistable_envelope` | PostgreSQL rejects the envelope data itself, such as a NUL character or out-of-range date (SQLSTATE 22P02, 22P05, 22021, 22007 or 22008) |

The message is acknowledged only after the quarantine insert commits. Every other failure, including lost connections, timeouts, missing permissions or tables, and a full disk, is retried and never quarantined. If the quarantine write itself fails, the message stays unacknowledged and the worker retries, so later events wait until the database recovers.

The primary key is a SHA-256 of the message ID and content, so redelivery does not add a row. Two separate publications with identical bytes and message ID also count once. Identifiers come from the rejected message and are unverified; NUL characters are replaced and values are cut to 255 characters. Logs contain only the fixed reason.

Content can include captured credentials. The application role can insert rows and read the hash, reason and time, but cannot read content or identifiers, or update or delete rows. Review metadata with the administrative role, without selecting `content`:

```powershell
docker compose -f infrastructure/compose.yaml exec -T postgres psql -U hia_admin -d hia -c "SELECT quarantined_at, reason, source_type, length(content) AS bytes FROM hia.quarantined_messages ORDER BY quarantined_at DESC LIMIT 20"
```

There is no automatic replay, alerting, size limit or retention policy. A rising count needs investigation, because a publisher fault could quarantine many messages. Apply migration 6 before starting a worker that uses it; without the table the worker reports not ready.

## Readiness and liveness

API `/health` reports process liveness; `/ready` checks database connectivity and returns 503 when unconfigured or unavailable. Readiness is informational and does not disable RabbitMQ publication when PostgreSQL is unavailable. The worker's loopback-only `/health` reports liveness and `/ready` combines the database check with consumer state. Connecting, backoff and stopped are not ready. `/ready` also reports `quarantined`, the number of quarantined messages; if that count cannot be read, the database is reported unavailable. `/analysis` returns 200 only when both analysis and the worker are ready, and 503 with `waiting` when analysis is idle but the worker is not ready. Neither probe proves complete event capture.
