# Phase 4 progress

## Stage 4.1 — validated

- Broker: RabbitMQ 4.4.2 with pinned manifest digest; isolated messaging network, no host ports, no plugins, dedicated non-default identities, scoped permissions and named persistent volume. See infrastructure/README.md for limits and operating procedures.
- Runtime: healthy listener, authorized and unauthorized authentication, out-of-scope declaration rejected, persistent confirmed message survived restart, test resources removed. Network membership and host bindings inspected; TCP probes from both honeypot networks and ingestion network failed as expected.
- Existing dual pipeline: two fresh Cowrie and four OpenCanary fingerprints reached the temporary sink with correct attribution. Cowrie rotated its dated log on the first check; retry passed without resetting offsets.
- Existing tests: 56 passed, typecheck and build passed. Vitest workers required elevated execution because sandbox spawning returned EPERM.
- RabbitMQ snapshot: 103.6 MiB, 0.23% CPU; total running containers approximately 302 MiB at that time.
- Backend and OpenCanary prior exit-137 status reported OOMKilled=false; the cause is unconfirmed. TLS trusted/negative tests passed during baseline recovery.

## Pending

- Stages 4.3–4.6: durable ingestion, recovery and live verification, final regression and documentation.
- Do not delete volumes or reset collectors; do not overwrite existing ingestion credentials or certificates. Do not merge.

## Stage 4.2 — validated

- Added RabbitPublisher with a durable exchange and bounded reject-publish queue, persistent mandatory publications, confirm/return checks, bounded pending work, timeout and reconnect. An optional file-based credential config integrates connection startup and graceful shutdown without replacing the existing sink.
- Real-broker test declared the empty production topology with the application identity and published and recovered a synthetic envelope through a separate temporary verification topology, then removed only that topology.
- Backend suite: 63 tests passed; typecheck and build passed. Real outage recovery and end-to-end publishing remain for later stages.
- Pending: Stages 4.3–4.6, including sink replacement and all failure/recovery and live pipeline tests.
