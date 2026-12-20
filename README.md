# Honeypot Intelligence & Assurance Workbench

A university cybersecurity project for honeypot integration, attack intelligence and security assurance. Phase 1 establishes the project foundation. Phase 2, Stage 2.1 configures Cowrie for an isolated local laboratory, and Stage 2.2 verifies SSH authentication events and log persistence at runtime.

## Project structure

```text
.
├── backend/               # Node.js 24, TypeScript and Express 5
│   ├── src/
│   │   ├── app.ts         # Express application factory
│   │   ├── server.ts      # HTTP server entry point
│   │   ├── config/        # Zod environment validation
│   │   └── logger.ts      # Pino structured logging
│   ├── tests/             # Vitest and Supertest
│   ├── .env.example
│   └── package.json
├── frontend/              # Reserved for the future React/Vite application
├── infrastructure/        # Local Cowrie laboratory
│   ├── compose.yaml       # Pinned Cowrie image, network and volumes
│   ├── cowrie/            # Lab configuration and synthetic user database
│   └── README.md          # Deployment and validation procedures
└── docs/
    └── architecture.md
```

## Installation

Install Node.js 24 LTS with npm. Run the following commands from the repository root in PowerShell.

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

To run the compiled backend in production mode, set `NODE_ENV=production` in the environment or `.env` before running `npm start`.

## Environment configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `test` or `production`. |
| `HOST` | `127.0.0.1` | Network interface on which the API listens. |
| `PORT` | `3000` | Integer TCP port from 1 to 65535. |
| `LOG_LEVEL` | `info` | Pino log level (`fatal`, `error`, `warn`, `info`, `debug`, `trace` or `silent`). |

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
