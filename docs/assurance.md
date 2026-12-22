# Honeypot assurance (Stages 8.1 to 8.3)

The assurance module (`backend/src/modules/assurance`) records which honeypots exist, checks their health and configuration, and stores the results. Stage 8.1 added the registry, assessments and common check interface. Stage 8.2 added the health and configuration checks. Stage 8.3 added event collection, gap reporting and test activity labels.

## Run a full assessment

From the repository root, with the laboratory running and the current backend image built:

```powershell
python infrastructure/assurance/assess.py cowrie-lab
```

Use `opencanary-lab` for the other honeypot, `--json` for the full evidence, and `--hours` to change the period checked for gaps. It takes about half a minute. The exit code is 0 when the assessment completed, whatever its result, and 1 otherwise.

The command runs on the Docker host and:

1. creates the assessment for the registered instance;
2. reads the settings of the honeypot, its collector, the backend, worker, PostgreSQL and RabbitMQ, and writes a snapshot;
3. labels and runs the service probe, then labels and sends the controlled interaction;
4. hashes the honeypot's log and counts the collector's delivery messages;
5. runs the checks and stores the results, then deletes the temporary files.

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
| `pipeline.event-collection` | A test event passes [every collection step](#event-collection) |
| `pipeline.collection-gaps` | Every event in the honeypot's recent log was stored once. See [collection gaps](#collection-gaps) |

The ports are 21, 22, 23, 80, 443, 445, 2121, 2222, 2223, 2375, 3306, 3389, 5432, 5672, 6379 and 8080, except those the instance is registered to use. A port counts as closed only if it refuses the connection. If it does not answer, the check is `Not Assessed`.

Findings include evidence and a recommendation. Nothing is corrected automatically.

## Data collection and access

**Snapshot.** `assess.py` asks Docker only for the fields it needs and never requests environment variables, commands or labels. Host paths outside the repository are reduced to a category. It also runs two fixed read-only queries: the worker's status endpoints, and the source IDs and types in the backend's registry. Token digests stay inside the backend container. The assessment rejects a snapshot with any unexpected field. The Docker socket is never mounted, and no container gets Docker access.

**Freshness.** A snapshot or probe that is missing, invalid, for another instance, more than 5 minutes old or dated in the future makes its checks `Not Assessed`.

**Probe.** The container joins only the honeypot's network, with no credentials, mounts or access to the database or broker. It connects to the registered host on predefined ports, reads at most one short line, and never sends data or attempts a login. The single login attempt belongs to the separate [controlled interaction](#event-collection). Responses are untrusted: they are limited to 100 printable characters.

## Event collection

Each assessment sends the honeypot one harmless interaction with a random one-time marker, and follows it through the pipeline. It is sent only to a registered instance, and only after its [test activity label](#test-activity-labels) is stored.

| Honeypot | Interaction | Expected event |
| --- | --- | --- |
| Cowrie | One SSH password login with the marker as user name and a fixed synthetic password. It must be rejected. No session or command follows | `cowrie.login.failed` |
| OpenCanary | One HTTP GET of `/index.html` with the marker as user agent | `3000` |

It runs in a short-lived container like the probe's: only on the honeypot's network, without credentials, storage or privileges.

`pipeline.event-collection` reports each step as confirmed, not confirmed or not assessed:

| Step | Confirmed when |
| --- | --- |
| Recorded by the honeypot | Its log contains the marker, or a stored event does |
| Forwarded by the collector | The backend stored it, which requires the collector's credentials. Otherwise, the collector no longer holds the event and logged an accepted delivery after it was recorded |
| Raw event stored exactly | The stored text has the same SHA-256 as the log line |
| Normalized correctly | It has the right source and honeypot type, all required fields, and the expected event type, category, protocol, addresses, ports, time and attributes. Incorrect fields are named, not shown |
| Linked to its raw event | The normalized record's own reference leads to the same raw event |

The check waits up to 15 seconds for the log entry and 45 seconds for storage. On failure it names the last confirmed step, and does not guess the cause. `normalizedAfterMs` is the time from sending to the normalized record. More than one stored copy is a warning.

## Collection gaps

`pipeline.collection-gaps` compares the honeypot's current log with stored raw events for the last 6 hours. Use `--hours` for 1 to 168. A short-lived container with no network, using the collector's own read access, hashes each log line. Only hashes, times and counts leave it.

| Result | Meaning |
| --- | --- |
| `possiblyMissing` | Logged events with no stored copy and no other explanation found. The collector does not resend what it has already read, so these may be permanent gaps. `firstUnmatchedAt` and `lastUnmatchedAt` give the range, including possibly queued events |
| `duplicates` | Stored copies beyond the number logged |
| `inTransit` | Events still in the collector's buffer, logged in the last minute, or possibly in the broker queue. Queued messages cannot be read without consuming them, so the queue length is only an upper limit |
| `storedWithoutLogEntry` | Stored events that the log should contain but does not, for example because it was changed |
| `quarantinedAllHoneypots` | Messages quarantined in the period. The application role cannot see which honeypot they came from |
| `notAssessedPeriods` | Parts that could not be compared because the log was rotated or is over 16 MB or 10,000 events |

Missing, duplicate, unmatched and quarantined events and paused processing are warnings. If there are none, but part of the period was not compared or events are in transit, the result is `Not Assessed`. Cowrie rotates its log daily at 00:00 UTC, so an assessment in the hours after that is normally `Not Assessed`. A pass means that every event the honeypot logged in the period was stored. It does not prove complete collection.

## Test activity labels

Migration 8 adds `hia.test_activities`. A label holds the instance, purpose, assessment ID, a time window of at most 10 minutes, and either a random marker or one client address. An event is test activity if it came from that instance within the window, and:

- its source address is the labelled one; or
- its user name or user agent is exactly the marker; or
- it shares a session and source address with an event that carries the marker.

Another client on the same honeypot at the same time therefore stays operational. Test activity is kept and appears in the `all` scope. The `exclude-known-test` scope leaves it out of statistics, correlation, manual rule evaluation and automatic alerts.

Each assessment stores two labels: the service probe by address for 90 seconds, and the interaction by marker for 60 seconds. The probe container reports its address and waits for the label before connecting. Migration 8 also labels earlier probes from their stored evidence.

To label other tests, such as Phase 9 experiments, call `TestActivityRepository.record` with the purpose `experiment` and wait for it before sending anything. An assessment ID is optional there. The database sets the start time and the application role cannot change or delete labels, so existing events cannot be labelled later.

An excluded event is matched when it is read, so a test session's connection event counts as operational until its login event is stored, usually within seconds. If the login event is lost, the rest of that session stays operational.

## Registry and stored results

Build the image, apply the migrations, then run these commands from the repository root in PowerShell. Each command runs in a temporary container that reuses the worker's definition and restricted database role, and leaves the running worker alone.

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
| `assess <instance-id>` | Assess without host data, so most checks are `Not Assessed` |
| `begin`, `label-probe`, `label-interaction`, `run` | Used by `assess.py` to create an assessment, label its activity and run its checks |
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

Only a completed assessment has a completion time and overall result, which the database enforces. Completion also requires every expected check result. Stopping the command marks the assessment `interrupted`. If the process is killed, the assessment stays `running` until its time limit, which is the sum of its check timeouts plus 60 seconds, and 5 minutes for `assess.py` to collect data, and is then reported as `interrupted`. The stored state remains `running` in that case, so read assessments through this module rather than directly from the table.

## Adding a check

Implement `AssuranceCheck` from `checks.ts` and add it to `createPlatformChecks` or `createCollectionChecks`:

- Provide a unique `id`, a `category` and, if 10 seconds is unsuitable, `timeoutMs` (at most 5 minutes).
- Return a status, evidence and optional recommendation. A `Passed` result needs evidence.
- Return `Not Assessed` when the check cannot run.
- Stop when `signal` aborts.

Checks run one at a time. An error, timeout or unusable result is recorded as `Not Assessed` with a fixed reason, and the remaining checks still run. Error messages are never stored, because they can contain connection details.

Checks must not put credentials or captured content in evidence. As a safety net, text under secret-like names and text that looks like a credential is replaced with `[redacted]`. This cannot recognize every secret.

## Database access

Migrations 7 and 8 add `hia.honeypot_instances`, `hia.assessments`, `hia.assessment_check_results` and `hia.test_activities`. The application role can:

- read all four tables;
- add instances and check results, but not change or delete them;
- create assessments only as `running`, and then update only their state, completion time and overall result;
- read and add test activity labels, but not set their start time, change or delete them.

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

See Stage 8.3 below for the current commands.

One live assessment of each laboratory honeypot then passed every check except event collection, which was `Not Assessed`. No insecure setting was found. The probes added two Cowrie connection events and no alerts or quarantined messages. All laboratory containers and volumes were unchanged.

## Stage 8.3 validation - 22 December 2026

All 243 backend tests, typecheck, build and Compose validation passed sequentially. Every failure was simulated in the isolated project, using a complete separate pipeline with synthetic credentials.

| Isolated check | Result |
| --- | --- |
| Migration 7 to 8, applied twice | Existing rows and permissions unchanged; earlier probe evidence became a label |
| Healthy pipeline | All checks passed, with no secrets, markers or event content in the output |
| Worker stopped | Last confirmed step: forwarded by the collector. Queued events reported in transit |
| Backend stopped | Last confirmed step: recorded by the honeypot. Events found in the collector's buffer |
| Collector stopped | Last confirmed step: recorded by the honeypot |
| Wrong source and altered category | Last confirmed step: raw event stored exactly. Both reported as incorrect |
| One stored event removed and one copied | 1 possibly missing and 1 duplicate |
| Rotated log | Earlier part of the period not assessed |
| Five real login failures during a test, from the test client's address | Counted as operational and raised one alert; the test events did not |
| Expired, early, partial and wrong-instance label matches | Remained operational |

The existing worker, statistics, correlation and detection verifiers also passed. To repeat these checks, build `backend/dist` and the image, run the `platform` part on new services, then the others. Each takes one to two minutes.

```powershell
docker compose -f infrastructure/phase75/compose.yaml up -d --wait postgres rabbitmq
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps migrate
python infrastructure/assurance/verify_assessment.py platform
docker compose -f infrastructure/phase75/compose.yaml up -d --wait rabbitmq
python infrastructure/assurance/verify_assessment.py interruptions
python infrastructure/assurance/verify_assessment.py gaps
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps --user 0:0 --entrypoint sh verify -c "mkdir -p /run/postgres; printf phase75-synthetic-app >/run/postgres/app-password; exec node /app/dist/modules/intelligence/verify-test-activity.js"
docker compose -f infrastructure/phase75/compose.yaml --profile worker down
```

Migration 8 was then applied to the laboratory database and only the worker was recreated. One live assessment of each honeypot passed every check:

| Live result | Cowrie | OpenCanary |
| --- | --- | --- |
| Collection steps confirmed | All 6 | All 6 |
| Recorded, received, normalized after sending | 1.8 s, 2.7 s, 2.7 s | 0.4 s, 1.7 s, 1.8 s |
| Logged events in 6 hours, with a stored copy | 17 of 17 | 17 of 17 |
| Possibly missing, duplicate, in transit | 0, 0, 0 | 0, 0, 0 |
| Events added by the assessment | 7 | 1 |

The `all` scope rose from 73 to 81 events. The `exclude-known-test` scope stayed at 57 with an identical breakdown, and there were no alerts or quarantined messages. Before that, labelling the two Stage 8.2 probe events in the migration had lowered it from 59 to 57. Earlier raw events were unchanged.

## Limitations

- An open HTTP port shows only that something accepts connections, because the probe sends no request.
- The unexpected-port list is small. A service on any other port is not detected.
- Configuration checks cover the honeypot container. Only status, mounts and networks are checked for its collector, and only status for the other services.
- Settings are those Docker reports at capture time. They do not detect changes made inside a container or vulnerable software.
- The source registry is read from the backend's current file, which could differ from what it loaded at startup.
- `assess.py` covers only the two laboratory honeypots and needs Docker access on the host. An external honeypot would need another way to collect its settings.
- Collection is tested with one event of one type per honeypot. Other event types and OpenCanary's FTP service are not traced.
- Gap reporting trusts the honeypot's own log. Activity that the honeypot did not log, or a log that was changed before it was read, can go unnoticed.
- Possibly missing events are not proof of loss, and the cause is not determined. A quarantined message also appears as possibly missing.
- Rotated logs are not read, even where they still exist.
- When an event is not stored, the collector's log shows only that some batch was accepted after it, not which events it contained.
- Address labels rely on the laboratory's isolated networks. Behind NAT or a proxy, a real client could share a labelled address for up to 90 seconds.
- If PostgreSQL is unavailable, the assessment cannot be stored and the command fails without a result.
- A check that blocks the Node.js process without yielding cannot be timed out. The assessment is then reported as interrupted after its limit.
- Assessments of the same instance can overlap. They have no retention policy, and there is no command to list past ones.
- Anyone who can run the command can register or assess instances. User authentication is planned for Phase 10.
