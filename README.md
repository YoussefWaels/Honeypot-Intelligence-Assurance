# Honeypot Intelligence & Assurance Workbench

A university cybersecurity project for honeypot integration, attack intelligence and security assurance. Phase 1 establishes the project foundation. Phase 2 configures and verifies an isolated Cowrie laboratory, Fluent Bit raw-event collection and authenticated HTTPS ingestion. Phase 3 adds OpenCanary and dual-honeypot ingestion. Phase 4 adds durable RabbitMQ queuing for authenticated raw events. Later phases add storage, detection, assurance and the website.

## Start here

| Document | Content |
| --- | --- |
| [Setup guide](docs/setup.md) | Install, start, stop, update and maintain the whole laboratory |
| [Demo guide](docs/demo.md) | The one guided demo of all core features, started with `demo.cmd` |
| [Managing honeypots](docs/honeypot-management.md) | Start, stop, create and remove honeypots on the website |
| [Automatic deletion](docs/retention.md) | How long events are kept |
| [SRS checklist](docs/srs-checklist.md) | The state of all 67 requirements |
| [Validation](docs/validation.md) | Results of the performance, recovery and isolation tests |
| [Backup and restore](docs/backup.md) | Save the data and rebuild it elsewhere |

The sections below describe the backend for development and how each phase was built.

## Project structure

```text
.
├── backend/               # Node.js 24, TypeScript and Express 5
│   ├── src/
│   │   ├── app.ts         # Express application factory
│   │   ├── server.ts      # HTTP server entry point
│   │   ├── config/        # Zod environment validation
│   │   ├── modules/ingestion/ # Authenticated ingestion and sink interface
│   │   └── logger.ts      # Pino structured logging
│   ├── tests/             # Vitest and Supertest
│   ├── .env.example
│   └── package.json
├── frontend/              # React/Vite web interface
├── infrastructure/        # Local honeypot laboratory
│   ├── compose.yaml       # Pinned images, network and volumes
│   ├── cowrie/            # Lab configuration and synthetic user database
│   ├── opencanary/        # HTTP and FTP lab configuration and runtime verifier
│   ├── fluent-bit/        # Raw-event collection and verification
│   └── README.md          # Deployment and validation procedures
└── docs/
    ├── setup.md           # Start here to run the laboratory
    ├── architecture.md
    └── ...                # One guide for each part
```

## Development installation

To run the whole laboratory, use the [setup guide](docs/setup.md) instead. Install Node.js 24 LTS with npm. Run the following commands from the repository root in PowerShell.

```powershell
cd backend
npm ci
Copy-Item .env.example .env
```

On macOS or Linux, use `cp .env.example .env` to copy the configuration file. If PowerShell blocks `npm.ps1`, use `npm.cmd` for the npm commands. The backend reads its optional `.env` file at startup. Environment variables set in the shell take precedence.

## Available commands

Run these commands from the `backend/` directory.

| Command | Purpose |
| --- | --- |
| `npm run dev` | Start the development server with automatic restart on changes. |
| `npm run typecheck` | Check the source, test and Vitest configuration types without emitting JavaScript. |
| `npm test` | Run the automated test suite once. |
| `npm run build` | Compile the backend into `dist/`. |
| `npm start` | Run the compiled backend. Run the build first. |
| `npm run format` | Format the code with Prettier. `npm run format:check` only reports what is not formatted. |

The `frontend/` directory has the same `typecheck`, `test`, `build` and `format` commands. Format the Python scripts from the repository root with `ruff format infrastructure` (Ruff 0.17.8, settings in `ruff.toml`).

To run the compiled backend in production mode, set `NODE_ENV=production` in the environment or `.env` before running `npm start`.

## Environment configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `test` or `production`. |
| `HOST` | `127.0.0.1` | Network interface on which the API listens. |
| `PORT` | `3000` | Integer TCP port from 1 to 65535. |
| `LOG_LEVEL` | `info` | Pino log level (`fatal`, `error`, `warn`, `info`, `debug`, `trace` or `silent`). |
| `INGESTION_SOURCES` | Unset | JSON registry of per-instance source IDs, types and SHA-256 token digests. |
| `INGESTION_SINK` | Disabled | Set to `rabbitmq` for confirmed durable publication. |
| `INGESTION_SOURCES_FILE` | Unset | File-based source registry, as an alternative to `INGESTION_SOURCES`. |
| `RABBITMQ_HOST`, `RABBITMQ_USER`, `RABBITMQ_VHOST`, `RABBITMQ_PASSWORD_FILE` | Unset | Complete RabbitMQ connection settings and a file-based password. |
| `RABBITMQ_PORT` | `5672` | RabbitMQ AMQP port when messaging is configured. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | Unset | Server certificate and private key; both are required for a non-loopback ingestion listener. |

The development API listens on the local loopback interface by default. Invalid environment configuration prevents startup. The application emits structured JSON logs and reports invalid configuration by variable name. Keep local `.env` files out of Git.

## Health endpoint

With the development server running, check its health locally.

```powershell
curl.exe http://127.0.0.1:3000/health
```

`GET /health` returns HTTP 200 with `{"status":"ok"}`. Unknown routes return HTTP 404 with `{"error":"Not found"}`.

## Architecture

The project follows a modular monolith architecture with planned separate API and background worker entry points sharing the backend TypeScript codebase. See the [architecture document](docs/architecture.md) for the Phase 1 boundaries, future technology responsibilities and the outstanding OpenCanary forwarding decision.

## Phase 2, Stages 2.1 and 2.2 – Cowrie laboratory

The Compose configuration uses Cowrie 3.1.12 in simulated shell mode with SSH on container port `2222`, persistent JSON logs and an isolated internal Docker network. It publishes no host ports. The service has limits of 512 MiB RAM and 0.5 CPU. Telnet is disabled pending a later laboratory test.

With Docker Desktop running Linux containers, validate the configuration and obtain the pinned image from the repository root in PowerShell.

```powershell
docker compose -f infrastructure/compose.yaml config --quiet
docker compose -f infrastructure/compose.yaml pull cowrie
```

See the [Cowrie infrastructure guide](infrastructure/README.md) for the pre-start isolation review, startup and shutdown commands, log access, resource budget and Telnet configuration. Use only the synthetic lab login and benign simulated commands. Stage 2.1 validation ends before service startup.

With Cowrie running, repeat the Stage 2.2 authentication and persistence verification using the locally installed Python and Docker CLI.

```powershell
python infrastructure/cowrie/verify_runtime.py
```

This test uses the pinned image's existing SSH client library in a temporary container on the isolated network, verifies the failed and successful login events, and recreates Cowrie while retaining all named volumes. See the [runtime verification procedure and results](infrastructure/README.md#stage-22-runtime-and-event-verification) before running the test.

## Phase 2, Stage 2.3 – Fluent Bit log collection

Fluent Bit 5.2.2 reads the dedicated Cowrie log volume in read-only mode and retains each original JSON line as a string in `raw_event`. The `verification` Compose profile starts an isolated collector with only loopback networking, a 128 MiB RAM limit, 0.25 CPU, persisted offsets and bounded filesystem buffering. Its temporary output is local Docker logs, and its state volume is reserved for verification.

With Cowrie running, validate and launch the collector and run the repeatable verification from the repository root in PowerShell.

```powershell
docker compose -f infrastructure/compose.yaml --profile verification config --quiet
docker compose -f infrastructure/compose.yaml --profile verification pull fluent-bit
docker compose -f infrastructure/compose.yaml --profile verification up -d --pull never --no-deps fluent-bit
python infrastructure/fluent-bit/verify_collection.py
```

See the [Fluent Bit configuration, test procedure and results](infrastructure/README.md#stage-23-fluent-bit-log-collection) for the initial collection, exact raw-event comparison, rotation and record-size behavior, checkpoint recovery and isolation checks.

## Phase 2, Stage 2.4 – Backend event ingestion API

`POST /api/v1/ingestion/events` accepts authenticated JSON arrays of records with a `raw_event` string. The ingestion module derives source identity and honeypot type from per-instance Basic credentials, validates each record, and preserves the original raw string and server receipt time. The runtime sink publishes to RabbitMQ and confirms routability and durable acceptance before success; an unconfigured sink returns HTTP 503.

See the [event ingestion API contract](docs/event-ingestion.md) for configuration, authentication, request and response examples, limits, authenticated HTTPS transport and messaging behavior. The existing `GET /health` endpoint continues to work independently of ingestion configuration.

## Phase 2, Stage 2.5 – End-to-end ingestion

The `ingestion` Compose profile runs the containerized backend and a dedicated Fluent Bit collector on an internal ingestion network. The collector reads Cowrie's log volume read-only, sends authenticated HTTPS JSON batches, and maintains separate ingestion offsets and buffers. The Phase 4 backend now publishes confirmed events to RabbitMQ; the former in-memory sink and fingerprint report are no longer runtime features.

See the [end-to-end deployment and verification guide](infrastructure/README.md#stage-25-end-to-end-cowrie-to-backend-integration) for local certificate and credential generation, startup, shutdown, test commands, results and limitations. The Phase 1 localhost development workflow is still available.

## Phase 3, Stage 3.1 – OpenCanary laboratory

The opt-in `opencanary` Compose profile configures the official OpenCanary 0.9.10 image with a pinned digest, simulated HTTP on TCP 8080 and FTP on TCP 2121, and persistent rotating JSON event logs. It runs as UID/GID 65534 with a 256 MiB RAM limit and 0.25 CPU on its own isolated internal bridge, with no published ports.

Validate and obtain the image from the repository root in PowerShell.

```powershell
docker compose -f infrastructure/compose.yaml --profile opencanary config --quiet
docker compose -f infrastructure/compose.yaml --profile opencanary pull opencanary
```

Stage 3.1 covered configuration before startup. See the [OpenCanary infrastructure guide](infrastructure/README.md#stage-31-opencanary-honeypot-configuration) for configuration, startup and shutdown, log retention and Docker Desktop limitations.

## Phase 3, Stage 3.2 – OpenCanary runtime verification

With OpenCanary running and no other clients active on its laboratory network, run the repeatable verification from the repository root.

```powershell
python infrastructure/opencanary/verify_runtime.py
```

The verifier reuses the pinned OpenCanary image and Python standard library to generate four synthetic HTTP/FTP events both before and after recreating only OpenCanary. It checks the exact retained JSON log bytes, three additional startup events, runtime isolation, listener addresses and resource usage. The existing named volumes are retained and both temporary clients are removed. OpenCanary remains running at the end. See the [runtime verification procedure and results](infrastructure/README.md#stage-32-opencanary-runtime-verification).

## Phase 3, Stage 3.3 – OpenCanary log collection

The opt-in `opencanary-verification` profile runs a network-disabled Fluent Bit collector with a read-only OpenCanary log mount and separate persistent state. It writes original lines in `raw_event` to local Docker logs. See the [collection guide](infrastructure/README.md#stage-33-opencanary-log-collection) for startup, verification and retention limits.

## Phase 3, Stage 3.4 – Dual-honeypot ingestion

The dual-ingestion profile adds a dedicated OpenCanary collector with its own credentials and checkpoint. Both collectors use authenticated HTTPS to the existing backend while the honeypots remain on separate internal networks. See the [dual-honeypot guide](infrastructure/README.md#stage-34-dual-honeypot-ingestion) for credential preparation, startup, shutdown, verification and limitations.

## Phase 4 - durable raw-event queuing

The isolated RabbitMQ 4.4.2 service stores persistent raw-event envelopes in a durable bounded queue. Only the backend joins its messaging network; no service ports are published to the host. Up to two requests can each pipeline 16 confirmed publications within a 60-second deadline; the collectors wait 75 seconds for a response. HTTP 200 requires confirmation for every accepted record; failures return 503 and a partial result. Retries and ambiguous confirms can produce duplicates, and bounded collector buffers can lose events during prolonged outages. There is no exactly-once guarantee.

See the [Phase 4 operating and verification guide](infrastructure/README.md#stage-43--durable-ingestion-sink) and [ingestion contract](docs/event-ingestion.md) for startup, shutdown, recovery, envelope fields, security boundaries and test limitations.

## Phase 7 - attack intelligence and detection

Internal modules provide event statistics, cross-honeypot correlation and a [rule engine](docs/intelligence.md#rule-engine) with 30 detection rules for password attacks, access, scanning, web and FTP attacks, and commands. The worker compares every new event with the rules and stores alerts with their evidence. Each rule can be switched on or off and adjusted on the website. The [web API](docs/web-api.md) provides them to signed-in administrators. See the [intelligence guide](docs/intelligence.md) for behavior, verification and limitations.

## Phase 8 - honeypot assurance

Run `python infrastructure/assurance/assess.py cowrie-lab` (or `opencanary-lab`) to check a laboratory honeypot's services, isolation, container settings and event pipeline. It sends one labelled test event through the pipeline and compares the honeypot's recent log with stored events to report possible collection gaps. Test activity is excluded from operational statistics and alerts. The backend can also record assessment requests, which `assess.py --process-requests` or `--watch` carries out on the Docker host, and provides reports, history and comparison. See the [assurance guide](docs/assurance.md) for the checks, access rules and limitations.

## Phase 10 - web platform

Stage 10.1 adds the web API with administrator sign-in, on `http://127.0.0.1:3100` and reachable only from this computer. It serves events, alerts, detection settings, honeypot status and assessments. See the [web API guide](docs/web-api.md) for setup, creating the first user, endpoints and limitations.

Stages 10.2 to 10.4 add the web interface at the same address: sign-in, an overview, honeypot status and details, an event explorer with a timeline, alerts with their evidence, detection settings, and assessments with reports, history and comparison. See the [web interface guide](docs/frontend.md). The redesign adds a CSV export of the filtered events and an activity report to print or save as PDF.

Honeypots can be started, stopped, created from templates and removed [on the website](docs/honeypot-management.md), and old events can be [deleted automatically](docs/retention.md).

What is requested in the interface, such as an assessment or a new honeypot, waits for the runner. The demo launcher includes it. Otherwise start it in the project folder on the Docker host and leave it open:

```powershell
python infrastructure/assurance/assess.py --watch
```

**MVP scope.** The MVP covers attack intelligence and honeypot assurance. Controlled experiments (Phase 9), and registering and editing honeypots that run elsewhere, are postponed SRS functions and are not implemented. They are listed as [future work](docs/srs-checklist.md#future-work).
