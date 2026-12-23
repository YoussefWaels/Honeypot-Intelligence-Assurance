# Architecture

## Modular monolith

Honeypot Intelligence & Assurance Workbench uses one backend TypeScript codebase organized into modules by business responsibility. The API and background worker will run as separate Node.js processes, with shared module logic, configuration and infrastructure integrations in the same backend package.

- The API process uses Express to handle HTTP requests. Phase 1 provides the server entry point, application factory and health endpoint.
- The background worker process consumes raw events, normalizes them and runs automatic attack-intelligence analysis.
- Business modules for honeypot integration, attack intelligence and security assurance will expose internal interfaces for use by the API and worker. Module ownership should guide how future code and data access are organized.

The application factory (`backend/src/app.ts`) constructs Express independently of server startup. The API entry point (`backend/src/server.ts`) validates its environment with Zod, initializes Pino logging and opens the HTTP listener. Future worker startup can reuse the shared configuration and logging infrastructure as its requirements develop.

## Planned technology responsibilities

| Component | Technology |
| --- | --- |
| API and worker runtime | Node.js 24 LTS and TypeScript |
| HTTP API | Express 5 |
| Environment validation | Zod |
| Structured application logging | Pino |
| Persistent storage and data access (future) | PostgreSQL and Drizzle ORM |
| Asynchronous messaging | RabbitMQ 4.4.2 and amqplib |
| Web application | React, Vite, TypeScript, Tailwind CSS, shadcn/ui, TanStack Query and Recharts |
| Local service orchestration | Docker Compose |
| SSH honeypot (Phase 2, Stage 2.1) | Cowrie simulated shell |
| HTTP and FTP honeypot (Phase 3, Stage 3.1) | OpenCanary simulated services |
| Log collection (Phase 2, Stage 2.3) | Fluent Bit Tail input |
| Event ingestion (Phase 2, Stage 2.4) | Express route, Zod validation and asynchronous sink interface |
| Automated testing | Vitest and Supertest |

Phase 1 established the backend foundation and reserved repository directories for frontend and infrastructure work. Its `GET /health` endpoint indicates that the API is responding. Database, messaging, honeypot integration, authentication and assurance implementation were deferred to later phases.

## Cowrie laboratory (Phase 2, Stages 2.1 and 2.2)

Cowrie has its own Compose service and isolated internal bridge network, with its JSON events stored in a dedicated Docker volume. The initial configuration enables SSH and uses the simulated shell backend. The Phase 1 API continues to run independently. The later ingestion API receives events through a separate collector boundary. See the [infrastructure guide](../infrastructure/README.md) for deployment constraints and commands.

Stage 2.2 verifies login outcomes and session correlation directly against Cowrie's JSON log from a temporary client on the isolated network. The verifier recreates Cowrie and checks JSON log and SSH host key persistence using the existing named volumes. See the [runtime verification procedure](../infrastructure/README.md#stage-22-runtime-and-event-verification).

## Log collection (Phase 2, Stage 2.3)

Cowrie writes newline-delimited JSON to its dedicated `cowrie_logs` volume. Fluent Bit mounts only that Cowrie volume read-only, tails the active `cowrie.json` file with no parser, and retains every accepted original line as a string in `raw_event`. The original event timestamp, field order and whitespace are retained within that string. The collector maintains its own SQLite reading checkpoints and bounded filesystem buffer.

During Stage 2.3 the collector runs in the `verification` profile with `network_mode: none`, delivering `raw_event` records to local stdout. The dedicated `fluent_bit_verify_state` volume contains verification checkpoints and buffered records. When HTTP forwarding is introduced, it will use a separate ingestion state volume and a fresh Tail database so verification offsets cannot skip existing active-log events. Rotated archives require a deliberate backfill strategy.

The controlled restart test verifies recovery from a committed checkpoint and preservation of the source lines during that test. Delivery guarantees under faults, retries and backpressure require separate verification. See the [Fluent Bit infrastructure guide](../infrastructure/README.md#stage-23-fluent-bit-log-collection).

## Backend event ingestion API (Phase 2, Stage 2.4)

The ingestion module owns `POST /api/v1/ingestion/events`. It authenticates each collector instance against its configured source registry before parsing the bounded JSON request. Zod validates the batch and individual `raw_event` records. The module derives the trusted source ID and source type from the authenticated registry entry, associates accepted events with a server-generated receipt time and retains the original raw event string. Permanent validation failures and sink failures are reported separately by record index.

The asynchronous ingestion sink interface now uses a RabbitMQ publisher at runtime. It confirms durable, routable publication before acknowledging each valid event. With the sink disabled or the broker unavailable, ingestion fails with HTTP 503; the health endpoint remains independent of broker readiness. The process-local laboratory sink is retained only as a test double.

## End-to-end laboratory integration (Phase 2, Stage 2.5)

The `ingestion` Compose profile runs the backend on HTTPS port 8443 using a verified, pinned Node.js 24 slim image and lockfile dependencies. Cowrie remains on `cowrie_lab`, independently of the two-service `ingestion_lab` internal bridge. The ingestion collector reads the `cowrie_logs` volume read-only and forwards JSON batches to `backend-ingestion` with Basic authentication and both CA and hostname verification. Its `fluent_bit_ingest_state` volume is independent of the Stage 2.3 stdout verification state. No host ports are published.

Only the backend receives its server certificate, private key and source digest registry. Only the collector receives the public CA and its generated HTTP output credential configuration. Phase 2.5 originally used a process-local sink and loopback fingerprint report; Phase 4 replaces both runtime features with confirmed RabbitMQ publication. Earlier in-memory receipts were not migrated. See the [event ingestion API contract](event-ingestion.md) and [end-to-end laboratory guide](../infrastructure/README.md#stage-25-end-to-end-cowrie-to-backend-integration).

## OpenCanary laboratory (Phase 3, Stage 3.1)

The opt-in `opencanary` profile prepares OpenCanary on its own internal IPv4 bridge, `opencanary_lab`, with isolated gateway mode, masquerading disabled and no published ports. Its only services are simulated HTTP (TCP 8080) and FTP (TCP 2121). The process runs as an unprivileged user with a read-only root filesystem, all capabilities dropped and no-new-privileges. The `opencanary_logs` volume retains newline-delimited JSON events independently of Cowrie's logs and state. See the [infrastructure guide](../infrastructure/README.md#stage-31-opencanary-honeypot-configuration) for the configuration and offline validation.

Stage 3.1 prepared the honeypot before startup. Stage 3.2 verifies HTTP redirect, page and login events and FTP login denial using temporary clients on the isolated bridge. It verifies actual runtime privileges, listener and routing restrictions, exact ordered JSON record retention across container recreation and the additional startup events, with resource measurements. The verifier reuses the pinned image and leaves the existing project volumes and Phase 2 services intact. See the [runtime verification procedure](../infrastructure/README.md#stage-32-opencanary-runtime-verification). The event forwarding method, transport and event format at the ingestion boundary remain future integration decisions.

## OpenCanary collection (Phase 3, Stage 3.3)

The shared collection approach uses Fluent Bit Tail for both Cowrie and OpenCanary, with distinct source volumes and checkpoints. OpenCanary's verification collector has no network and emits unparsed source lines as `raw_event` to local stdout. An earlier architectural possibility was direct OpenCanary webhook forwarding. That would require a network path from the honeypot and a different delivery boundary. The file-based approach preserves the isolated honeypot network and uses the existing collector boundary. HTTPS delivery and source-specific ingestion state remain for Stage 3.4. See the [collection verification guide](../infrastructure/README.md#stage-33-opencanary-log-collection).

## Dual-honeypot ingestion (Phase 3, Stage 3.4)

The opt-in dual Compose override supplies a source registry containing distinct Cowrie and OpenCanary identities. Each ingestion collector mounts only its own honeypot log volume and HTTP credential, plus the public CA. Both communicate with the backend on `ingestion_lab`, while each honeypot remains on its separate internal network. The OpenCanary ingestion collector has a separate checkpoint and buffer volume from the other three collector states. Both send unparsed `raw_event` strings using HTTPS with CA and hostname verification. The backend authenticates the collector and supplies trusted source identity and receipt time. The Phase 4 runtime routes these records to RabbitMQ after authenticated HTTPS ingestion. See the [dual-honeypot guide](../infrastructure/README.md#stage-34-dual-honeypot-ingestion).

## Durable messaging (Phase 4)

The backend connects to RabbitMQ over an isolated internal bridge; neither honeypot nor either collector joins that bridge, and RabbitMQ publishes no host port. Dedicated application and verification credentials are generated outside Git. A durable direct exchange and bounded, reject-publish queue store persistent versioned raw-event envelopes on a named volume. Only the backend has application publisher credentials; a separate constrained inspector is reserved for controlled verification.

The backend acknowledges accepted records only after positive confirms and mandatory routing checks. The pending window, timeout and reconnect interval are bounded. Broker interruption, partial batches and lost confirms lead to retry and possible duplicates; finite collector retries and buffers can also lose data. This is not exactly-once delivery and does not guarantee losslessness through resource exhaustion. Consumer acknowledgment, dead-lettering and stable deduplication are deferred. See the [Phase 4 guide](../infrastructure/README.md#stage-43--durable-ingestion-sink).

## PostgreSQL infrastructure (Phase 5, Stage 5.1)

The optional PostgreSQL service uses its own persistent volume and internal isolated bridge, with no published host port. Its locally generated initialization credential is kept outside Git. No existing service joins the database bridge in this stage; a future authorized backend component must be attached explicitly and receive appropriately scoped credentials. Schemas, database clients and queue consumers are not implemented. See the [database operating guide](../infrastructure/README.md#stage-51--postgresql-infrastructure).

## Raw-event storage (Phase 5, Stage 5.2)

The backend has an isolated PostgreSQL connection pool and a raw-event repository. A separate administrative migration command creates a restricted application role and the versioned `hia.raw_events` schema. Original raw event strings are stored as JSONB strings and repeated publication UUIDs are checked for identical envelope data. No messaging consumer is implemented. See the [database operating guide](../infrastructure/README.md#stage-52--database-connection-and-raw-events).

## Permanent raw-event consumer (Phase 5, Stage 5.3)

An opt-in worker uses its own restricted RabbitMQ identity to consume one delivery at a time and persist it through the application database role. It acknowledges only after persistence, retries transient failures with bounded backoff, and moves invalid or conflicting messages to a restricted quarantine table before continuing. The API publisher remains separate. See the [consumer contract](event-ingestion.md#raw-event-consumer-stage-53).

## Event normalization foundation (Phase 6, Stage 6.1)

A source-independent common event model, adapter outcome contract and additive normalized-event schema establish the boundary for later processing. Trusted attribution remains on the referenced raw record. No adapter mappings or worker integration are enabled. See the [normalization design and verification](event-normalization.md).

## Normalization processing (Phase 6, Stage 6.4)

The worker commits raw evidence with a normalized event or durable fixed failure outcome before acknowledging a delivery. A bounded operator-invoked backfill uses the same transaction for historical raw records. Invalid envelopes and publication conflicts are [quarantined](event-ingestion.md#message-quarantine). See the [processing and backfill guide](event-normalization.md#processing-and-backfill-stage-64).

## Attack intelligence (Phase 7)

The worker runs automatic failed-authentication analysis in a loop separate from ingestion, using durable pending markers and per-stream state in PostgreSQL. Statistics, cross-honeypot correlation and explicit rule evaluation are internal modules, which the [web API](web-api.md) uses. See the [intelligence design and validation](intelligence.md).

## Honeypot assurance (Phase 8)

The assurance module registers honeypot instances, runs checks through one common interface and stores assessments and check results in PostgreSQL. It is an internal service with an operator command, using the restricted application role. It has no schedule or Docker access; the web API exposes its operations. A host-side script supplies a sanitized configuration snapshot, the result of a short-lived network probe, one marked test interaction, and hashes of the honeypot's log for comparison with stored events. Test activity is recorded in PostgreSQL before it is sent, and the intelligence module excludes it from operational results. To start an assessment, the backend only records a request for a registered instance in PostgreSQL. The host-side script claims it atomically, so no container needs Docker access. See the [assurance design and operating guide](assurance.md).

## Web API and interface (Phase 10)

The web API is a third process from the same codebase, beside ingestion and the worker. It reuses the intelligence and assurance modules, and adds modules for authentication and HTTP. It has its own container, a network shared with no other service, and a restricted PostgreSQL role (`hia_web`) that cannot change events, alerts, results or users. Its port is published only on the host's loopback address, and honeypots and collectors share no network with it. Sessions are stored in PostgreSQL. To start an assessment it only records a request, which the host-side script claims. See the [web API guide](web-api.md).

The same process serves the built React application from memory, so the browser uses one origin and no CORS. The build adds it to a separate image target; the images of ingestion and the worker do not contain it. The interface has no access of its own: all data comes through the signed-in API. See the [web interface guide](frontend.md).

Controlled experiments, and registering and editing honeypots that run elsewhere, are outside the MVP and postponed; see [future work](srs-checklist.md#future-work).

## Honeypot management and automatic deletion

The `honeypots` module records requests to start, stop, restart, create or remove a honeypot. The host-side runner claims them, as it does assessments, so the website still has no Docker access. New honeypots come from four fixed templates and get their own isolated network, collector, credentials and volumes in the laboratory's Compose project. See [managing honeypots](honeypot-management.md).

The `retention` module keeps the setting for old events. The worker applies it once a day through one database function that decides itself what may be deleted. No application role can delete from the event tables. See [automatic deletion](retention.md).
