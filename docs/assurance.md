# Honeypot assurance (Phase 8)

The assurance module (`backend/src/modules/assurance`) records which honeypots exist, checks their health and configuration, and stores the results. Stage 8.1 added the registry, assessments and common check interface. Stage 8.2 added the health and configuration checks. Stage 8.3 added event collection, gap reporting and test activity labels. Stage 8.4 added assessment requests, reports, history and comparison.

## Run a full assessment

From the repository root, with the laboratory running and the current backend image built:

```powershell
python infrastructure/assurance/assess.py cowrie-lab
```

Use `opencanary-lab` for the other honeypot, `--json` for structured output, and `--hours` to change the period checked for gaps. It takes about half a minute. The exit code is 0 when the assessment completed, whatever its result, and 1 otherwise.

The command runs on the Docker host and:

1. creates the assessment for the registered instance;
2. reads the settings of the honeypot, its collector, the backend, worker, PostgreSQL and RabbitMQ, and writes a snapshot;
3. labels and runs the service probe, then labels and sends the controlled interaction;
4. hashes the honeypot's log and counts the collector's delivery messages;
5. runs the checks and stores the results, then deletes the temporary files.

An assessment starts, stops and changes no laboratory service. Only one assessment of an instance can run at a time; a second one is refused.

## Requested assessments

The backend can also record that an assessment is wanted, for the host-side script to carry out. This is how the [web API](web-api.md) starts one.

```text
backend records a request (pending)
  -> assess.py on the Docker host claims it, which creates the assessment (running)
  -> collection and checks -> completed, or interrupted if it fails
```

### Start the assessment runner

Assessments started from the [web interface](frontend.md#assurance) wait until this runner is active. Open a terminal in the project folder on the computer that runs Docker:

```powershell
python infrastructure/assurance/assess.py --watch
```

Leave the terminal open. The runner looks for requests every 3 seconds, prints each one it takes and its result, and stops with Ctrl+C. It needs Python 3, Docker running, the laboratory started and the `hia-backend:phase-4` image. The web API has no Docker access, so it cannot start the runner.

```powershell
python infrastructure/assurance/assess.py --process-requests   # process pending requests, then exit
python infrastructure/assurance/assess.py --watch              # keep checking every 3 seconds until Ctrl+C
```

It also carries out what is requested on the Honeypots page; see [managing honeypots](honeypot-management.md).

- **Contents.** A request holds only a registered instance ID. The script decides what runs, and assesses only the laboratory honeypots and those it created itself, so a request cannot supply a command, address or option.
- **No runner.** The request stays `pending`, and nothing starts a runner automatically. Its status shows when it was requested and when it expires.
- **Duplicates.** An instance has at most one pending request. Asking again returns the same one. A request made during an assessment waits for it to finish.
- **Claiming.** One database statement claims the request and creates its assessment, so two runners cannot take the same request. Unique indexes allow one pending request and one running assessment per instance.
- **Abandoned work.** A pending request expires after 24 hours. A claimed one has the time limit of its assessment, about 10 minutes. If the runner fails or is stopped, it marks the assessment `interrupted`; if it is killed, the time limit does. An interrupted request is not retried, so request it again.

A request's state is `pending` or `expired`, and once claimed it is that of its assessment: `running`, `completed` or `interrupted`.

## Backend operations

`AssuranceManagement` in `management.ts` returns structured data. The [web API](web-api.md) provides these operations to signed-in administrators.

| Operation | Returns |
| --- | --- |
| `listInstances()` | Registered instances |
| `requestAssessment(instanceId)` | The new or already pending request |
| `getRequest(requestId)` | Its state, times, assessment ID and overall result |
| `getLatestReport(instanceId)` | The latest completed report, or null |
| `listHistory(instanceId, { limit, before })` | Assessments in every state, newest first, with counts per status. 20 by default, 100 at most; `before` is the last assessment ID of the previous page |
| `getReport(assessmentId)` | The full report |
| `compare(firstId, secondId)` | Each check in both assessments, in time order whichever is given first |

Invalid or unknown IDs give an `AssuranceError`, whose message is safe to show.

**Report.** It holds the overall result, the number of checks with each status, and for each check its title, explanation, status, findings, evidence and recommendation. A failed check always has a recommendation. Checks that were not assessed are also listed separately and counted in a note, because an overall `Failed` or `Warning` does not mention them. Every report states that passing does not prove the honeypot is fully secure or undetectable.

**Comparison.** Only two completed assessments of one instance can be compared. A check is `unchanged`, `improved`, `worsened`, `now assessed`, `no longer assessed`, or in only one of them. `findingsChanged` shows when the findings differ, even if the status is the same.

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

`pipeline.collection-gaps` compares the honeypot's log, including rotated files, with stored raw events for the last 6 hours. Use `--hours` for 1 to 168. A short-lived container with no network, using the collector's own read access, hashes each log line. Only hashes, times and counts leave it.

Events that [demo/clean_up.py](demo.md#what-is-deleted-afterwards) deleted on purpose are left out. It keeps a digest of each deleted line for 8 days in `infrastructure/assurance/runtime/deleted-lines.json`, which Git ignores. Without that file they would be reported as a possible gap.

| Result | Meaning |
| --- | --- |
| `possiblyMissing` | Logged events with no stored copy and no other explanation found. The collector does not resend what it has already read, so these may be permanent gaps. `firstUnmatchedAt` and `lastUnmatchedAt` give the range, including possibly queued events |
| `duplicates` | Stored copies beyond the number logged |
| `inTransit` | Events still in the collector's buffer, logged in the last minute, or possibly in the broker queue. Queued messages cannot be read without consuming them, so the queue length is only an upper limit |
| `storedWithoutLogEntry` | Stored events that the log should contain but does not, for example because it was changed |
| `quarantinedAllHoneypots` | Messages quarantined in the period. The application role cannot see which honeypot they came from |
| `notAssessedPeriods` | Parts that could not be compared: `rotated_log_unavailable` if a rotated file is unreadable or may have been deleted, `size_limit` beyond 16 MB or 10,000 events |

Missing, duplicate, unmatched and quarantined events and paused processing are warnings. If there are none, but part of the period was not compared or events are in transit, the result is `Not Assessed`. A pass means that every event the honeypot logged in the period was stored. It does not prove complete collection.

Cowrie starts a new log daily at 00:00 UTC and keeps old files. OpenCanary starts one at its size limit and keeps three. Rotated files written during the period are read from newest to oldest, stopping at the first that is unreadable or missing from the numbering, so nothing is compared across an unknown gap. Events older than OpenCanary's oldest kept file may have been deleted, so that part stays unassessed. The honeypots' logging configuration is unchanged.

## Test activity labels

Migration 8 adds `hia.test_activities`. A label holds the instance, purpose, assessment ID, a time window of at most 10 minutes, and either a random marker or one client address. An event is test activity if it came from that instance within the window, and:

- its source address is the labelled one; or
- its user name or user agent is exactly the marker; or
- it shares a session and source address with an event that carries the marker.

Another client on the same honeypot at the same time therefore stays operational. Test activity is kept and appears in the `all` scope. The `exclude-known-test` scope leaves it out of statistics, correlation, manual rule evaluation and automatic alerts.

Each assessment stores two labels: the service probe by address for 90 seconds, and the interaction by marker for 60 seconds. The probe container reports its address and waits for the label before connecting. Migration 8 also labels earlier probes from their stored evidence.

To label other tests, such as experiments ([future work](srs-checklist.md#future-work)), call `TestActivityRepository.record` with the purpose `experiment` and wait for it before sending anything. An assessment ID is optional there. The database sets the start time and the application role cannot change or delete labels, so existing events cannot be labelled later.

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
| `request <instance-id>`, `status <request-id>` | Request an assessment and follow it |
| `latest <instance-id>` | Print the latest completed report |
| `history <instance-id> [before-assessment-id]` | List assessments, newest first, 20 at a time |
| `report <assessment-id>` | Print a report as text |
| `show <assessment-id>` | Print a report as JSON |
| `compare <assessment-id> <assessment-id>` | Compare two assessments check by check |
| `begin`, `claim`, `label-probe`, `label-interaction`, `run`, `interrupt` | Used by `assess.py` |

Output is JSON, except for `register-lab` and `report`. Exit code 0 means the command worked, 1 means it failed or the assessment was interrupted, and 2 means incorrect usage. A completed assessment exits with 0 whatever its overall result, so scripts must read `overallResult`.

## Instance registry

| Field | Content |
| --- | --- |
| `instanceId` | Unique ID |
| `name` | Display name |
| `honeypotType` | `cowrie` or `opencanary` |
| `managementMode` | `managed` if this project holds its deployment configuration, `external` if it is operated elsewhere. Only a managed honeypot can be [started, stopped or removed](honeypot-management.md) on the website |
| `sourceId` | The authenticated ingestion source ID, unique per instance |
| `connection` | Host name or IP address, and optional network name |
| `expectedServices` | Name, protocol and port of each service that should be available |

Unknown fields are rejected, and every value has a narrow format. URLs, user names in addresses and credentials therefore have no valid place. Validation errors never repeat the input.

`sourceId` matches `source_id` on stored events. Source identities are defined only in the backend's secret registry file, not in the database, so there is no foreign key and registration does not confirm that the identity is configured. The `configuration.source-identity` check does. Registration reads and changes no events.

Registering the same definition again changes nothing. Reusing an instance ID or source ID with a different definition is refused, and there is no update command. Removed honeypots stay in the table, because their events and assessments refer to them; registering a laboratory honeypot again brings it back.

## Assessments and results

An assessment is `running`, `completed` or `interrupted`. Each check result has a check ID, category (`health`, `configuration`, `network` or `pipeline`), status, start and end time, evidence and optional recommendation.

The overall result is the first of these that applies:

1. `Failed` if any check failed.
2. `Warning` if any check gave a warning.
3. `Not Assessed` if any check was not assessed, or there were no checks.
4. `Passed` only if every check passed.

An assessment that lacks any of the 15 expected checks, such as one by an earlier version, is shown as `Not Assessed` instead of `Passed` wherever it is read, and its report names the missing checks. The stored result is not changed.

`Failed` and `Warning` can hide the fact that other checks were not assessed, so reports list those separately.

Only a completed assessment has a completion time and overall result, which the database enforces. Completion also requires every expected check result. Stopping the command marks the assessment `interrupted`. If the process is killed, the assessment stays `running` until its time limit, which is the sum of its check timeouts plus 60 seconds, and 5 minutes for `assess.py` to collect data, and is then reported as `interrupted`. The stored state remains `running` until the next assessment of that instance starts, so read assessments through this module rather than directly from the table.

## Adding a check

Implement `AssuranceCheck` from `checks.ts` and add it to `createPlatformChecks` or `createCollectionChecks`:

- Provide a unique `id`, a `category` and, if 10 seconds is unsuitable, `timeoutMs` (at most 5 minutes).
- Return a status, evidence and optional recommendation. A `Passed` result needs evidence.
- Return `Not Assessed` when the check cannot run.
- Stop when `signal` aborts.

Checks run one at a time. An error, timeout or unusable result is recorded as `Not Assessed` with a fixed reason, and the remaining checks still run. Error messages are never stored, because they can contain connection details.

Checks must not put credentials or captured content in evidence. As a safety net, text under secret-like names and text that looks like a credential is replaced with `[redacted]`. This cannot recognize every secret.

## Database access

Migrations 7 to 9 add `hia.honeypot_instances`, `hia.assessments`, `hia.assessment_check_results`, `hia.test_activities` and `hia.assessment_requests`. The application role can:

- read all five tables;
- add instances and check results, but not change or delete them;
- create assessments only as `running`, and then update only their state, completion time and overall result;
- create assessment requests only as `pending`, and then update only their state and assessment ID;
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

## Stage 8.4 validation - 22 December 2026

All 253 backend tests, typecheck, build and Compose validation passed sequentially. In the isolated project:

| Isolated check | Result |
| --- | --- |
| Migration 8 to 9, applied twice | Existing assessments, results and permissions unchanged, except that expired running assessments became `interrupted` |
| Request without a runner | Stayed `pending`; a second request returned the same one; an unregistered instance was refused |
| Two runners and one request | Assessed once. A direct assessment of the same instance was refused meanwhile |
| Runner failure | Assessment marked `interrupted`; the instance could be assessed again |
| Expiry, history, paging, comparison and database permissions | Passed with the restricted role, then rolled back |
| Rotated log | Compared while readable. Once unreadable, its period was not assessed |

The Stage 8.2 and 8.3 scenarios passed again. To run the request scenarios, use `python infrastructure/assurance/verify_assessment.py requests` in place of a part above.

Migration 9 was then applied to the laboratory database, and only the worker was recreated. One request for each honeypot stayed `pending` until `assess.py --process-requests --hours 24` completed it:

| Live result | Cowrie | OpenCanary |
| --- | --- | --- |
| Overall result | Warning | Warning |
| Checks | 14 Passed, 1 Warning | 14 Passed, 1 Warning |
| Test event normalized after | 1.5 s | 0.8 s |
| Logged events in 24 hours, with a stored copy | 38 of 52 | 49 of 115 |
| Possibly missing | 14 | 66 |

The warning is `pipeline.collection-gaps`. Every unmatched log entry was written before the platform stored its first event from that honeypot, at 04:56 UTC for Cowrie and 04:59 UTC for OpenCanary that day. All later entries have a stored copy. The three stored Cowrie events without a log entry are synthetic markers that the Stage 4.3 and 4.4 broker tests published directly, so the honeypot never logged them. These are true findings about the period, so they are reported rather than suppressed. The 6-hour assessments in Stage 8.3 did not reach back that far.

The `all` scope rose from 81 to 89 events. The `exclude-known-test` scope stayed at 57 with an identical breakdown, with no alerts or quarantined messages. Earlier raw events and check results were unchanged.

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
- A deleted Cowrie log file cannot be recognized as missing. Its events then appear as stored without a log entry, and any that were also lost go unnoticed.
- When an event is not stored, the collector's log shows only that some batch was accepted after it, not which events it contained.
- Address labels rely on the laboratory's isolated networks. Behind NAT or a proxy, a real client could share a labelled address for up to 90 seconds.
- If PostgreSQL is unavailable, the assessment cannot be stored and the command fails without a result.
- A check that blocks the Node.js process without yielding cannot be timed out. The assessment is then reported as interrupted after its limit.
- Nothing starts a runner automatically, and the backend cannot tell whether one is active. It can only show that a request is still pending.
- Assessments and requests have no retention policy.
- Requests do not record who made them. The web API logs the user ID.
- Anyone who can run the command on the Docker host can register or assess instances. Only the web API requires sign-in.
