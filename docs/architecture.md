# Architecture

## Modular monolith

Honeypot Intelligence & Assurance Workbench uses one backend TypeScript codebase organized into modules by business responsibility. The API and background worker will run as separate Node.js processes, with shared module logic, configuration and infrastructure integrations in the same backend package.

- The API process uses Express to handle HTTP requests. Phase 1 provides the server entry point, application factory and health endpoint.
- The background worker process will handle asynchronous tasks such as event ingestion and attack intelligence processing in a future phase.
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
| Asynchronous messaging (future) | RabbitMQ and amqplib |
| Web application (future) | React and Vite |
| Local service orchestration | Docker Compose |
| SSH honeypot (Phase 2, Stage 2.1) | Cowrie simulated shell |
| Automated testing | Vitest and Supertest |

Phase 1 established the backend foundation and reserved repository directories for frontend and infrastructure work. The only HTTP endpoint is `GET /health`, which indicates that the API is responding. Database, messaging, honeypot integration, authentication and assurance implementation were deferred to later phases.

## Cowrie laboratory (Phase 2, Stages 2.1 and 2.2)

Cowrie has its own Compose service and isolated internal bridge network, with its JSON events stored in a dedicated Docker volume. The initial configuration enables SSH and uses the simulated shell backend. The Phase 1 API continues to run independently. Event forwarding and ingestion remain future integration stages. See the [infrastructure guide](../infrastructure/README.md) for deployment constraints and commands.

Stage 2.2 verifies login outcomes and session correlation directly against Cowrie's JSON log from a temporary client on the isolated network. The verifier recreates Cowrie and checks JSON log and SSH host key persistence using the existing named volumes. See the [runtime verification procedure](../infrastructure/README.md#stage-22-runtime-and-event-verification).

## OpenCanary integration decision

OpenCanary is a planned honeypot integration. The team still needs to confirm its event forwarding method, including the transport and event format. That decision will inform the design of the ingestion boundary and worker processing in a later phase.
