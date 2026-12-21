# Backend event ingestion – Phase 2, Stage 2.4

The Express API receives batches of raw honeypot events from a trusted collector. This stage establishes and tests the ingestion boundary on the local loopback interface. The existing Cowrie and Fluent Bit verification services continue independently. HTTPS forwarding will be configured in Stage 2.5.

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
| Maximum request body | 4 MiB (4,194,304 bytes) |
| Batch size | 1–1,000 records |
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
| 413 | `batch_too_large` | Array contains too many records |
| 415 | `unsupported_media_type` | Missing/unsupported content type, charset or content encoding |
| 503 | `ingestion_unavailable` | Authenticated request with no configured sink |
| 503 | Acceptance/rejection/failure summary | One or more valid records could not be accepted by the sink |
| 500 | `internal_error` | Unexpected internal API error |

An individual error response is an object such as `{"error":"unauthorized"}`. Authentication failures return a Basic authentication challenge. Responses use fixed error codes and contain no raw event strings, credential values or exception details. Ingestion responses use `Cache-Control: no-store`.

## Source authentication and configuration

The server uses the authenticated Basic username to look up a configured instance ID, and compares the SHA-256 digest of the supplied token against the registered digest with Node.js's `timingSafeEqual`. An empty registry authorizes no instances. The registry rejects duplicate IDs and duplicate token digests, ensuring credentials are distinct between instances. Generate high-entropy tokens (at least 32 random bytes) independently for each instance and store their digests in the server configuration. Ordinary human passwords are unsuitable for the unsalted high-entropy token digest scheme.

| Environment variable | Values and default |
| --- | --- |
| `INGESTION_SOURCES` | Optional JSON array with at most 128 configured sources and a 65,536-character configuration-string limit. Each source has `id`, `type` and `tokenSha256` fields. Omitted means no authorized sources. |
| `INGESTION_SINK` | `disabled` or `laboratory`. Omitted means disabled. |
| `NODE_ENV` | Existing runtime mode. The laboratory sink is rejected in production mode. |
| `HOST` | Existing listen address. Enabling the laboratory sink requires `127.0.0.1` or `::1`. |

Instance IDs contain 1–64 letters, digits, periods, underscores or hyphens, starting with a letter/digit. Source types are trusted configuration labels of 1–32 lowercase letters, digits, underscores or hyphens, starting with a letter. A digest is a 64-character hexadecimal SHA-256 value. Registry configuration, raw tokens and private environment files belong outside Git. Invalid configuration is reported by variable/field name, without logging its contents. A configured laboratory sink also requires at least one source.

For a controlled local test, the following PowerShell commands generate two independent temporary synthetic tokens without displaying them, then configure the server using only their digests.

```powershell
$tokenA = node -p "require('node:crypto').randomBytes(32).toString('base64url')"
$tokenB = node -p "require('node:crypto').randomBytes(32).toString('base64url')"
$sha = [System.Security.Cryptography.SHA256]::Create()
$digestA = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($tokenA))).Replace('-', '').ToLowerInvariant()
$digestB = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($tokenB))).Replace('-', '').ToLowerInvariant()
$sha.Dispose()
$env:INGESTION_SOURCES = ConvertTo-Json -Compress -InputObject @(
    @{ id = 'cowrie-lab-a'; type = 'cowrie'; tokenSha256 = $digestA }
    @{ id = 'cowrie-lab-b'; type = 'cowrie'; tokenSha256 = $digestB }
)
$env:INGESTION_SINK = 'laboratory'
$env:NODE_ENV = 'development'
$env:HOST = '127.0.0.1'
$env:PORT = '3000'
```

In the same PowerShell session, from `backend/`, build and start the compiled server in a child process, leaving the token variables available to the local client. Perform this test with port 3000 available.

```powershell
npm.cmd run build
$backendProcess = Start-Process -FilePath node -ArgumentList 'dist/server.js' -WindowStyle Hidden -PassThru
```

After `GET /health` responds, send an example event from the same session by constructing the Authorization header in memory.

```powershell
Invoke-RestMethod http://127.0.0.1:3000/health
$basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("cowrie-lab-a:$tokenA"))
$body = ConvertTo-Json -Compress -InputObject @(
    @{ raw_event = ' { "eventid": "cowrie.session.connect", "timestamp": "2001-01-01T00:00:00Z" } ' }
)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:3000/api/v1/ingestion/events `
    -Headers @{ Authorization = "Basic $basic" } -ContentType 'application/json' -Body $body
```

To finish the local test, stop the child process and remove the temporary credentials and registry from the session.

```powershell
if (-not $backendProcess.HasExited) { Stop-Process -InputObject $backendProcess }
Remove-Item Env:INGESTION_SOURCES, Env:INGESTION_SINK
Remove-Variable tokenA, tokenB, digestA, digestB, basic
```

## Ingestion sink and limitations

The modular ingestion component depends on an asynchronous `IngestionSink.accept(event)` interface. The explicitly enabled `LaboratoryIngestionSink` retains up to 256 events and 8 MiB of total UTF-8 raw-event content in process memory. Both limits are enforced independently. When capacity is exhausted, new records fail without evicting previously accepted records. There is no external API for retrieving the retained events. The snapshot method is provided for internal laboratory tests.

Acceptance means that the configured sink accepted the event. The laboratory sink has no durable storage, and terminating or restarting the process discards its retained records. There is no persistent quarantine for malformed events, idempotency key, deduplication mechanism or downstream delivery guarantee in this stage. API requests, raw events, Authorization headers and sink error details are omitted from application logs.

When a valid batch partially fails at its sink, a transmitting client can retry the entire batch after HTTP 503. Already accepted records can consequently be duplicated. The 200 response acknowledges individual permanent validation failures as well as accepted events, and a collector receiving it can drop the rejected records from its buffer. HTTP forwarding must account for request and batch size limits, resource bounds, handling of permanent rejections and possible duplicate records. Future RabbitMQ integration can implement the same sink interface with explicit acceptance and retry semantics.

## Fluent Bit HTTPS integration (Stage 2.5)

Fluent Bit's HTTP output supports a Basic username and password. The future configuration can use the following output parameters after a trusted HTTPS listener, laboratory networking and a separate production ingestion checkpoint have been established. Host, CA path and certificate name must match that future deployment. This is an illustrative output block, with the destination and credential values supplied externally.

```ini
[OUTPUT]
    Name                http
    Match               cowrie.raw
    Host                ${INGESTION_HOST}
    Port                ${INGESTION_HTTPS_PORT}
    URI                 /api/v1/ingestion/events
    HTTP_Method         POST
    Format              json
    Json_Date_Key       false
    HTTP_User           ${INGESTION_INSTANCE_ID}
    HTTP_Passwd         ${INGESTION_INSTANCE_TOKEN}
    TLS                 On
    TLS.Verify          On
    TLS.Verify_Hostname On
    TLS.CA_File         ${INGESTION_CA_FILE}
    Log_Response_Payload Off
```

The client will send JSON arrays without compression and verify the server certificate and hostname. Keep each instance's token external to tracked configuration. See [Fluent Bit HTTP](https://docs.fluentbit.io/manual/data-pipeline/outputs/http) and [transport security](https://docs.fluentbit.io/manual/administration/transport-security). The existing Stage 2.3 verification collector remains network-disabled; its offsets and buffered data belong to the temporary stdout test. Stage 2.5 must use a separate ingestion volume and checkpoint so verification offsets cannot skip source events during live forwarding. Use the active-file and archive rotation strategy documented in the [infrastructure guide](../infrastructure/README.md#stage-23-fluent-bit-log-collection).

Stage 2.5 implements this transport in the `ingestion` Compose profile. The server additionally accepts `TLS_CERT_FILE`, `TLS_KEY_FILE` and `INGESTION_SOURCES_FILE` (the latter instead of the inline registry), with a complete certificate/key pair required for a non-loopback laboratory listener. The optional `INGESTION_LAB_REPORT=enabled` setting requires the laboratory sink and TLS. `GET /api/v1/laboratory/report` is reachable only over TLS from the backend's own loopback address and exposes a count, SHA-256 fingerprints of the accepted original UTF-8 event strings, trusted source IDs/types and receipt timestamps. It returns 404 to other clients. The ordinary HTTP development listener, including its loopback-only laboratory sink, remains supported. See the [actual configuration and verification results](../infrastructure/README.md#stage-25-end-to-end-cowrie-to-backend-integration).

Stage 3.4 uses the same endpoint and unchanged request format for OpenCanary. A distinct `opencanary-lab` credential maps to source type `opencanary`. The authenticated registry, rather than identity fields in the submitted payload, determines attribution. Separate OpenCanary ingestion and verification offsets prevent verification activity from advancing ingestion. See the [dual-honeypot guide](../infrastructure/README.md#stage-34-dual-honeypot-ingestion) for the laboratory setup and replay limitations.

## Automated verification

Run from `backend/` in PowerShell. HTTP tests start temporary servers bound to `127.0.0.1` and use synthetic fixtures and the laboratory sink. Docker services are independent of these tests.

```powershell
npm.cmd test
npm.cmd run typecheck
npm.cmd run build
```

### Validation results – 20 December 2026

| Check | Result |
| --- | --- |
| Automated test suite | 50/50 passed, including all 11 Phase 1 tests |
| Type checking | Passed |
| Production build | Passed |
| Compiled backend smoke test | Localhost health, authenticated ingestion, unauthorized request and malformed-body response passed |
| Logging verification | Compiled server logs omitted the test credentials and event payloads; invalid registry startup logged only the configuration field name |

The ingestion tests cover per-instance source authentication and duplicate credentials, spoofed source attribution, original-string equality, malformed outer JSON and individual records, unsupported content types and encodings, invalid UTF-8, request/batch/event byte and count limits, independent processing after a sink failure, exhausted sink capacity and disabled-sink behavior. The compiled entry-point smoke test used a temporary loopback listener and synthetic credentials. No Docker service was started or changed during Stage 2.4.
