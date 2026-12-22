# Honeypot assurance (Stages 8.1 and 8.2)

The assurance module (`backend/src/modules/assurance`) records which honeypots exist, checks their health and configuration, and stores the results. Stage 8.1 added the registry, assessments and common check interface. Stage 8.2 added the checks below. End-to-end event collection is not checked until Stage 8.3.

## Run a full assessment

From the repository root, with the laboratory running and the current backend image built:

```powershell
python infrastructure/assurance/assess.py cowrie-lab
```

Use `opencanary-lab` for the other honeypot, and add `--json` for the full evidence. The exit code is 0 when the assessment completed, whatever its result, and 1 otherwise.

The command runs on the Docker host and:

1. reads the registered instance from the database;
2. reads the settings of the honeypot, its collector, the backend, worker, PostgreSQL and RabbitMQ, and writes a snapshot;
3. probes the honeypot from a short-lived container;
4. runs and stores the assessment in a second short-lived container, then deletes the temporary files.

It starts, stops and changes no laboratory service.

## Checks

| Check | Passes when |
| --- | --- |
| `health.honeypot-container` | The honeypot is running and has not restarted or run out of memory |
| `health.expected-services` | Every registered service responds. SSH and FTP must identify themselves; HTTP is only checked for an open connection |
| `network.unexpected-services` | Every other port in a fixed list of 16 refuses connections |
| `network.published-ports` | No port is published on the host. A loopback-only port is a warning |
| `network.isolation` | The honeypot's networks are internal and shared with no other container, including PostgreSQL and RabbitMQ, and it does not use the host network |
| `configuration.privileges` | It is unprivileged, not root, adds no capabilities, drops the defaults, blocks privilege escalation and has no host devices or processes |
| `configuration.mounts` | It has no Docker socket, sensitive, secret or writable host mount. Other mounts from outside the project are a warning |
| `configuration.resource-limits` | Memory, CPU and process limits are set. A missing limit is a warning |
| `configuration.source-identity` | The backend's source registry contains the registered source ID with the right type |
| `pipeline.collector` | The honeypot's own collector is running, reads a honeypot volume read-only and shares a network with the backend |
| `pipeline.rabbitmq` | The broker accepts the worker's identity and the event queue has a consumer |
| `pipeline.postgresql` | The application role can query the database |
| `pipeline.worker` | Event processing, its database and analysis are ready, and nothing is quarantined. Quarantined messages are a warning |
| `pipeline.event-collection` | Always `Not Assessed` until Stage 8.3 |

A healthy honeypot therefore has an overall result of `Not Assessed` for now. This is intended: running components do not prove that events are collected, and a lack of recent events does not prove a failure.

The ports are 21, 22, 23, 80, 443, 445, 2121, 2222, 2223, 2375, 3306, 3389, 5432, 5672, 6379 and 8080, except those the instance is registered to use. A port counts as closed only if it refuses the connection. If it does not answer, the check is `Not Assessed`.

Findings include evidence and a recommendation. Nothing is corrected automatically.

## Data collection and access

**Snapshot.** `assess.py` asks Docker only for the fields it needs and never requests environment variables, commands or labels. Host paths outside the repository are reduced to a category. It also runs two fixed read-only queries: the worker's status endpoints, and the source IDs and types in the backend's registry. Token digests stay inside the backend container. The assessment rejects a snapshot with any unexpected field. The Docker socket is never mounted, and no container gets Docker access.

**Freshness.** A snapshot or probe that is missing, invalid, for another instance, more than 5 minutes old or dated in the future makes its checks `Not Assessed`.

**Probe.** The container joins only the honeypot's network, with no credentials, mounts or access to the database or broker. It connects to the registered host on predefined ports, reads at most one short line, and never sends data or attempts a login. Responses are untrusted: they are limited to 100 printable characters.

## Probe side effects

Probes create real honeypot events. In the live run, each Cowrie assessment added one `cowrie.session.connect` and one `cowrie.session.closed` event. OpenCanary recorded none.

- **Alerts:** probes cannot trigger the failed-authentication rule, because it counts only `cowrie.login.failed` and a probe never attempts a login.
- **Statistics:** the Cowrie events are included in both the `all` and `exclude-known-test` scopes, adding two connection events and possibly one source IP. They are not excluded automatically.
- **Correlation:** the honeypots are on separate networks, so their probes normally have different addresses. Docker can reuse an address, so one address alone does not identify a probe.

The `health.expected-services` evidence records each probe's address and time window. To count the events created by probes:

```sql
SELECT r.source_id, count(*) AS probe_events
FROM hia.assessment_check_results c
JOIN hia.assessments a USING (assessment_id)
JOIN hia.honeypot_instances i USING (instance_id)
JOIN hia.raw_events r ON r.source_id = i.source_id
JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id
WHERE c.check_id = 'health.expected-services'
  AND host(n.source_ip) = c.evidence->>'probeAddress'
  AND n.occurred_at BETWEEN (c.evidence->>'probeStartedAt')::timestamptz - interval '1 second'
                        AND (c.evidence->>'probeEndedAt')::timestamptz + interval '1 second'
GROUP BY r.source_id;
```

## Registry and stored results

Apply migration 7, build the image, then run these commands from the repository root in PowerShell. Each command runs in a temporary container that reuses the worker's definition and restricted database role, and leaves the running worker alone.

```powershell
docker compose -f infrastructure/compose.yaml --profile worker build raw-event-worker
docker compose -f infrastructure/compose.yaml --profile database-tools run --rm --no-deps database-migrate

docker compose -f infrastructure/compose.yaml --profile worker run --rm --no-deps --entrypoint node raw-event-worker dist/modules/assurance/cli.js register-lab
```

Replace `register-lab` with one of:

| Command | Purpose |
| --- | --- |
| `register-lab` | Register the two laboratory instances. Safe to repeat |
| `list` | List registered instances |
| `assess <instance-id>` | Used by `assess.py`. On its own it has no snapshot or probe, so most checks are `Not Assessed` |
| `show <assessment-id>` | Print a stored assessment |

Output is JSON, except for `register-lab`. Exit code 0 means the command worked, 1 means it failed or the assessment was interrupted, and 2 means incorrect usage. A completed assessment exits with 0 whatever its overall result, so scripts must read `overallResult`.

## Instance registry

| Field | Content |
| --- | --- |
| `instanceId` | Unique ID |
| `name` | Display name |
| `honeypotType` | `cowrie` or `opencanary` |
| `managementMode` | `managed` if this project holds its deployment configuration, `external` if it is operated elsewhere. `managed` does not mean the platform can start or stop it |
| `sourceId` | The authenticated ingestion source ID, unique per instance |
| `connection` | Host name or IP address, and optional network name |
| `expectedServices` | Name, protocol and port of each service that should be available |

Unknown fields are rejected, and every value has a narrow format. URLs, user names in addresses and credentials therefore have no valid place. Validation errors never repeat the input.

`sourceId` matches `source_id` on stored events. Source identities are defined only in the backend's secret registry file, not in the database, so there is no foreign key and registration does not confirm that the identity is configured. The `configuration.source-identity` check does. Registration reads and changes no events.

Registering the same definition again changes nothing. Reusing an instance ID or source ID with a different definition is refused, and there is no update or delete command yet.

## Assessments and results

An assessment is `running`, `completed` or `interrupted`. Each check result has a check ID, category (`health`, `configuration`, `network` or `pipeline`), status, start and end time, evidence and optional recommendation.

The overall result is the first of these that applies:

1. `Failed` if any check failed.
2. `Warning` if any check gave a warning.
3. `Not Assessed` if any check was not assessed, or there were no checks.
4. `Passed` only if every check passed.

`Failed` and `Warning` can hide the fact that other checks were not assessed, so review the individual results.

Only a completed assessment has a completion time and overall result, which the database enforces. Completion also requires every expected check result. Stopping the command marks the assessment `interrupted`. If the process is killed, the assessment stays `running` until its time limit, which is the sum of its check timeouts plus 60 seconds, and is then reported as `interrupted`. The stored state remains `running` in that case, so read assessments through this module rather than directly from the table.

## Adding a check

Implement `AssuranceCheck` from `checks.ts` and add it to `createPlatformChecks` in `platform-checks.ts`:

- Provide a unique `id`, a `category` and, if 10 seconds is unsuitable, `timeoutMs` (at most 5 minutes).
- Return a status, evidence and optional recommendation. A `Passed` result needs evidence.
- Return `Not Assessed` when the check cannot run.
- Stop when `signal` aborts.

Checks run one at a time. An error, timeout or unusable result is recorded as `Not Assessed` with a fixed reason, and the remaining checks still run. Error messages are never stored, because they can contain connection details.

Checks must not put credentials or captured content in evidence. As a safety net, text under secret-like names and text that looks like a credential is replaced with `[redacted]`. This cannot recognize every secret.

## Database access

Migration 7 adds `hia.honeypot_instances`, `hia.assessments` and `hia.assessment_check_results`. The application role can:

- read all three tables;
- add instances and check results, but not change or delete them;
- create assessments only as `running`, and then update only their state, completion time and overall result.

This is the application role shared with the worker and API. A separate assurance role would isolate it further.

## Stage 8.1 validation - 22 December 2026

All 171 backend tests, typecheck, build and Compose validation passed sequentially. In an isolated temporary PostgreSQL:

- Upgrading a version 6 database to version 7, twice, left existing rows and permissions identical.
- `verify.ts` confirmed registration, conflicts, result rules, expiry and denied operations with the application role, and rolled back its data.
- All commands worked, including unregistered instances, unknown assessments, incorrect usage and an unavailable database.
- An assessment whose process was killed showed no overall result, and was reported as `interrupted` after its time limit.

Migration 7 was then applied to the laboratory database and both instances were registered. One assessment of each completed as `Not Assessed`. Existing events, the queue, volumes and running containers were unchanged, and no service was recreated.

## Stage 8.2 validation - 22 December 2026

All 213 backend tests, typecheck, build and Compose validation passed sequentially. `infrastructure/assurance/verify_assessment.py` passed in the isolated project, using disposable containers. No live service was stopped.

| Simulated condition | Result |
| --- | --- |
| Healthy honeypot and pipeline | All checks passed except event collection |
| Snapshot 6 minutes old and no probe | Dependent checks `Not Assessed` |
| Honeypot, collector and worker stopped, source identity removed, insecure honeypot settings | Reported as `Failed`, with missing limits as `Warning` |
| Wrong service on the SSH port, extra open port, broker stopped | Reported as `Failed` |
| Synthetic secrets in container environment and source registry | Absent from the snapshot and results |

The insecure container was created for inspection but never started. The Docker socket rule was tested only with simulated data.

To repeat it:

```powershell
docker compose -f infrastructure/phase75/compose.yaml up -d --wait postgres rabbitmq
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps migrate
python infrastructure/assurance/verify_assessment.py
docker compose -f infrastructure/phase75/compose.yaml --profile worker down
```

One live assessment of each laboratory honeypot then passed every check except event collection, which was `Not Assessed`. No insecure setting was found. The probes added two Cowrie connection events and no alerts or quarantined messages. All laboratory containers and volumes were unchanged.

## Limitations

- An open HTTP port shows only that something accepts connections, because the probe sends no request.
- The unexpected-port list is small. A service on any other port is not detected.
- Configuration checks cover the honeypot container. Only status, mounts and networks are checked for its collector, and only status for the other services.
- Settings are those Docker reports at capture time. They do not detect changes made inside a container or vulnerable software.
- The source registry is read from the backend's current file, which could differ from what it loaded at startup.
- `assess.py` covers only the two laboratory honeypots and needs Docker access on the host. An external honeypot would need another way to collect its settings.
- If PostgreSQL is unavailable, the assessment cannot be stored and the command fails without a result.
- A check that blocks the Node.js process without yielding cannot be timed out. The assessment is then reported as interrupted after its limit.
- Assessments of the same instance can overlap. They have no retention policy, and there is no command to list past ones.
- Anyone who can run the command can register or assess instances. User authentication is planned for Phase 10.
