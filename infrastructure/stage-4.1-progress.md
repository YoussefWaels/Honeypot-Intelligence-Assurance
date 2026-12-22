# Phase 4 progress

## Stage 4.1 — validated

- Broker: RabbitMQ 4.4.2 with pinned manifest digest; isolated messaging network, no host ports, no plugins, dedicated non-default identities, scoped permissions and named persistent volume. See infrastructure/README.md for limits and operating procedures.
- Runtime: healthy listener, authorized and unauthorized authentication, out-of-scope declaration rejected, persistent confirmed message survived restart, test resources removed. Network membership and host bindings inspected; TCP probes from both honeypot networks and ingestion network failed as expected.
- Existing dual pipeline: two fresh Cowrie and four OpenCanary fingerprints reached the temporary sink with correct attribution. Cowrie rotated its dated log on the first check; retry passed without resetting offsets.
- Existing tests: 56 passed, typecheck and build passed. Vitest workers required elevated execution because sandbox spawning returned EPERM.
- RabbitMQ snapshot: 103.6 MiB, 0.23% CPU; total running containers approximately 302 MiB at that time.
- Backend and OpenCanary prior exit-137 status reported OOMKilled=false; the cause is unconfirmed. TLS trusted/negative tests passed during baseline recovery.

## Review workflow

- The project owner accepted the unresolved oversized collector-chunk risk for the isolated, low-volume university MVP. The issue remains deferred reliability work, not a resolved defect.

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

## PR #4 batch reliability correction

- Review reproduced the old sequential behavior: a valid 900-record request with a simulated 6 ms per-confirm delay exceeded the collectors' former four-second response timeout, and the backend kept starting records after disconnect.
- Repeating that same simulated-latency test against the correction returned HTTP 200 for all 900 records in 991 ms, with a peak of 16 concurrent publications.
- The backend now admits at most two requests and starts at most 16 publications per request, sharing the publisher's existing 32-confirm bound. An overall 60-second deadline begins before JSON parsing; the five-second confirm timeout remains unchanged. Deadline or observed disconnect prevents starting further records; already submitted publications remain potentially ambiguous.
- The record-count ceiling was removed because Fluent Bit sends whole chunks. The request byte ceiling increased from 4 MiB to 8 MiB; this is still finite, and Fluent Bit's chunk size is a soft limit rather than a guaranteed hard bound. A larger valid request receives 413 and the pinned collector does not retry it. This remains a blocking data-loss risk; the requested no-permanent-rejection guarantee is not yet satisfied.
- Separate v2 collector output files use a 75-second timeout and retain the existing credentials. The migration does not replace original files, source registry, TLS files, offsets or volumes.
- In isolated live tests, the corrected backend confirmed 900-record HTTPS batches in 487–736 ms. The pinned Fluent Bit image sent 1,800 synthetic records in one request to a temporary backend and RabbitMQ queue; it retried an injected 503 and a separate connection reset. All 2,700 synthetic messages preserved their exact raw events and attribution, and the temporary topology was removed. A further size-stress test split a source larger than 8 MiB into five requests, the largest 4,131,828 bytes; all test records were preserved. Production queue entries were not consumed.
- A live dual-honeypot regression matched two Cowrie and four OpenCanary source fingerprints against the existing queue. Original named volume mounts remained unchanged; the production queue retained its existing messages.
- The final backend suite passed 71 tests, plus typecheck and build. A per-record Fluent Bit output experiment was rejected after it silently lost one synthetic record on a connection reset; the live collectors were restored to whole-chunk mode and their retry behavior was reverified.
- Remaining limitations: finite collector buffers/retries may lose data in prolonged outages; whole-batch retry or disconnect can duplicate confirmed or ambiguous submissions; publication UUIDs are not stable idempotency keys. There is no exactly-once guarantee.

## Oversized collector-chunk investigation (deferred)

- Restarted the existing six laboratory containers without recreating their volumes. The existing production queue retained 48 ready messages at the post-start check.
- Reproduced the blocker in an isolated topology: a valid 9,003,591-byte synthetic HTTPS batch received HTTP 413; a separate actual oversized synthetic chunk sent by the pinned Fluent Bit image was classified as non-retryable. The synthetic queue and network were removed; application events were not consumed.
- Explored a candidate with a 16 MiB supported body limit, weighted request admission, retryable over-limit responses, unlimited collector retries within the existing finite output buffer, and bounded cancellation-aware publisher drain waits. In isolated experiments, valid 9,003,591-byte HTTPS requests and a 9,043,501-byte Fluent Bit chunk were delivered with exact synthetic raw-event preservation after both 503 and reset tests. A 16,746,687-byte test was accepted and a 16,926,759-byte test returned retryable 503. These candidate changes were not deployed or committed.
- The candidate did not establish safe behavior above its new limit: the temporary Fluent Bit collector exited with code 139 during an oversized filesystem-buffer retention test before retry and restart recovery could be verified. No Docker OOM event was observed; the cause remains unconfirmed. Merely moving the limit with indefinite retries could leave an oversized chunk stuck until the finite buffer fills, so this is not a validated correction.
- The checked-in backend, Compose configuration and backend image tag were restored; the unvalidated experimental diff is retained only as `infrastructure/ingestion/runtime/oversize-investigation-experimental.patch`, an ignored runtime file. The disposable test directory and labeled test volume were removed after verifying their identity; the temporary server, network and empty synthetic queue were also removed. Existing laboratory volumes and queued events were preserved.
- The restored baseline passed 71 backend tests, typecheck, build and combined Compose validation. The six existing services remained running and RabbitMQ was healthy. No new live honeypot regression was attempted after the unresolved retention test failure; previous Phase 4 results above remain historical evidence.
- Future reliability work must establish a reliable bounded streaming/spooling parser or a tested loss-safe chunk-splitting boundary, with controlled over-limit, restart, retry, exact-content and resource tests. Buffer exhaustion and invalid or individually oversized records must remain explicitly documented.

## Isolated MVP risk assessment

- The 8 MiB ingestion limit can reject a valid Fluent Bit chunk with HTTP 413, which the pinned output treats as non-retryable. A whole chunk can consequently be lost. The collector chunk target is not a hard request-size bound, and the largest previously observed normal request does not establish one. Finite retries and buffering can also cause loss during outages; retries can produce duplicates.
- The project owner explicitly accepted this known limitation for the isolated, low-volume university MVP. Keep sessions bounded, monitor collector errors including HTTP 413 and non-retryable chunks, and preserve the source logs and volumes where possible; source log rotation and collector buffering still limit retention. Queue counts and the absence of observed errors do not prove completeness.
- This risk is not appropriate for evidence collection or experiments that depend on complete event capture, nor for production use. Do not describe delivery as lossless or exactly once.
- Deferred reliability and assurance work: prevent loss from oversized valid chunks within bounded resources; verify recovery and exact content under resets, retries and buffer exhaustion; and design collection-gap reporting for rejected chunks, exhausted buffering and other observable loss. Reporting must communicate detection limits and must not imply that every gap can be detected.
