# Phase 4 progress

## Stage 4.1 — validated

- Broker: RabbitMQ 4.4.2 with pinned manifest digest; isolated messaging network, no host ports, no plugins, dedicated non-default identities, scoped permissions and named persistent volume. See infrastructure/README.md for limits and operating procedures.
- Runtime: healthy listener, authorized and unauthorized authentication, out-of-scope declaration rejected, persistent confirmed message survived restart, test resources removed. Network membership and host bindings inspected; TCP probes from both honeypot networks and ingestion network failed as expected.
- Existing dual pipeline: two fresh Cowrie and four OpenCanary fingerprints reached the temporary sink with correct attribution. Cowrie rotated its dated log on the first check; retry passed without resetting offsets.
- Existing tests: 56 passed, typecheck and build passed. Vitest workers required elevated execution because sandbox spawning returned EPERM.
- RabbitMQ snapshot: 103.6 MiB, 0.23% CPU; total running containers approximately 302 MiB at that time.
- Backend and OpenCanary prior exit-137 status reported OOMKilled=false; the cause is unconfirmed. TLS trusted/negative tests passed during baseline recovery.

## Review workflow

- Pull request #4 is open against main for review. Do not merge without explicit approval.

## Stage 4.2 — validated

- Added RabbitPublisher with a durable exchange and bounded reject-publish queue, persistent mandatory publications, confirm/return checks, bounded pending work, timeout and reconnect. An optional file-based credential config integrates connection startup and graceful shutdown without replacing the existing sink.
- Real-broker test declared the empty production topology with the application identity and published and recovered a synthetic envelope through a separate temporary verification topology, then removed only that topology.
- Backend suite: 63 tests passed; typecheck and build passed. Real outage recovery and end-to-end publishing remain for later stages.
- Stage 4.3 replaced the sink; recovery is recorded below.

## Stage 4.3 — validated

- Runtime ingestion now requires the configured RabbitMQ sink, uses no laboratory fallback, retains source authentication and HTTPS validation, and returns 503 for unconfirmed records. Application configuration and Compose attach only the backend to the messaging network.
- A dedicated inspector identity has read permission only to the production queue; its credential was added without replacing existing identities. The controlled inspector requeues unacknowledged messages and does not print payloads.
- Live HTTPS test: authorized synthetic event received a successful confirmed response and its envelope matched source, type and raw fingerprint in the queue; wrong credentials and malformed input were rejected. Inspection left the message ready in the queue.
- The old sink-report verifier is retired. Backend suite: 64 tests passed, typecheck and build passed; both affected Compose variants validated.

## Stage 4.4 — validated

- Paused RabbitMQ: a live authenticated unconfirmed event returned HTTP 503, both collectors logged retries, and six fresh Cowrie/OpenCanary fingerprints reached the queue after unpause without manual credential changes.
- The same six persistent production-format envelopes remained available after a controlled RabbitMQ restart. The inspector requeued all messages and did not acknowledge them.
- A separate limited test queue rejected an overflow with a negative confirm and retained its first message. Production queue is capped at 64 MiB with reject-publish.
- Existing collectors have 10 retries and 32 MiB output buffers; prolonged outages or buffer exhaustion can discard chunks. Ambiguous confirms and partial batch retries may duplicate messages. No exactly-once guarantee.

## Stage 4.5 — validated

- A separate live run produced 2 fresh Cowrie connection events and 4 fresh OpenCanary HTTP/FTP events. All six original source fingerprints and trusted source IDs/types matched persistent queue envelopes both before and after a controlled broker restart.
- The verifier requeued inspected events; container identities and named-volume mounts remained unchanged. A separate authenticated HTTPS test passed, rejected incorrect credentials and malformed input, and confirmed the synthetic accepted envelope in the queue.
- Existing strict TLS verification passed trusted CA, untrusted CA and wrong hostname cases. Three isolated-network TCP probes failed as expected; only broker and backend joined messaging. All six services had no host port bindings or OOM flags and no error-level log lines in the inspected 60-second window.
- Snapshot: broker 96.32 MiB / 0.52% CPU; six containers approximately 276 MiB / 1.52% CPU combined.

## Stage 4.6 - final regression and review

- Full backend suite: 64/64 tests passed; TypeScript typecheck and production build passed. The production dependency audit reported zero vulnerabilities.
- Base, verification, honeypot, messaging, ingestion and dual-override Compose configurations validated. Live TLS, security, persistence, recovery and dual-honeypot tests are recorded above.
- Updated the infrastructure verifier to use the current Phase 4 backend image; its authentication, permission and persistent-message restart test passed again.
- Main, architecture, ingestion contract and infrastructure guides describe the durable sink, operations and delivery limitations. The earlier laboratory sink remains only as a test double; historical verifier entry points are retired.
- Fetched origin/main and found no incoming commits relative to the feature branch. Generated RabbitMQ credentials are ignored and are not tracked; no named volumes or existing credentials were removed or reset.
- Known limitations: collector retries and buffers are finite and can lose events; lost confirms and partial batch retries can duplicate events; inspection requeues at most 64 messages and requires no active consumer; AMQP is plaintext on the isolated local bridge; no production consumer or exactly-once guarantee.
