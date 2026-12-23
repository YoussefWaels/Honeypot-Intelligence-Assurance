# Event statistics foundation (Stage 7.1)

`IntelligenceRepository.statistics` is an internal, read-only database operation; it exposes no endpoint. It accepts validated filters for an explicit scope, half-open time range `[from, to)`, source IP, authenticated instance ID, honeypot type, category and service. Arrays match any value within a field; different fields are combined with AND. Timestamps require an explicit UTC offset. A missing filter imposes no restriction; empty arrays and invalid ranges are rejected. IPs use PostgreSQL host-address equality, including IPv6. Fields with no value do not match a filter on that field.

Analysis time is the normalized occurrence time when present; otherwise it is the trusted ingestion receipt time. Normalizers only populate occurrence time where they can interpret the source timestamp. This choice is per event, not a guarantee that source clocks are accurate. Daily buckets use UTC. Counts are decimal strings to avoid JavaScript integer precision loss. The result gives total normalized rows, distinct non-null source IPs, and grouped counts by category, original event type, protocol, authenticated instance ID with honeypot type, and UTC day. Null groups explicitly count missing event types or protocols. The only common service indicator is `protocol`; it may be transport (such as TCP) or an application protocol, and must not be presented as a reliably identified application service. No service is derived from ports or payloads. Empty selections return zero counts and an empty breakdown.

Every normalized row references one immutable raw publication UUID. Aggregate results omit IDs, raw text, messages, attributes and credentials. Authorized evidence investigation can reproduce a group using its scope, filters, grouping value and time period and join `hia.normalized_events.raw_event_id` to `hia.raw_events.publication_id` under existing evidence-access controls. Results do not themselves grant evidence access. The single query produces all counts from one database snapshot, uses parameters and existing SELECT privileges, and writes no logs. No migration or new index is introduced: the small MVP dataset does not yet justify write/storage overhead; measure real query plans before indexing. Aggregation scans and unbounded grouping can become expensive on larger datasets.

## Scope and limitations

Since Stage 8.3, `exclude-known-test` also leaves out events that match a recorded [test activity label](assurance.md#test-activity-labels). New tests must be labelled this way instead of extending the fixed exclusions below.

Since Stage 11.2 it also leaves out what OpenCanary logs about itself when it starts: events of type `1001` without a source address, 3 for each start. They are not test activity, so `testActivity` stays false. The stored events are unchanged and appear in the `all` scope.

The caller must choose `all` or `exclude-known-test`. The latter excludes records from the explicitly synthetic publisher IDs `stage53-synthetic` and `stage65-broker-synthetic`, and records attributed to `cowrie-lab`/`cowrie` or `opencanary-lab`/`opencanary` whose occurrence falls in the documented Stage 6.5 controlled interaction window, rounded to normalized milliseconds, inclusive. This bounded window can include unrelated concurrent events and is therefore a conservative exclusion, not proof of individual origin. Events outside the window from those same instances remain included. The verification allowed timestamp tolerance and ingestion delays; some test events may fall outside that window or have no occurrence time. The Stage 5.4 report identifies two controlled runs but does not record their exact windows or publication IDs, so they cannot safely be excluded automatically. See [normalization validation](event-normalization.md#live-validation-and-phase-6-closure-stage-65) and [Stage 5.4 verification](../infrastructure/README.md#stage-54---postgresql-integration-validation-and-phase-review).

Neither scope proves that any remaining record is a real attack or operational activity. Historical provenance is incomplete, some test records remain unidentified, and future tests require explicit evidence and a maintained labelling policy. The filter does not use source IP as a test label. Results cover normalized rows only; malformed, unsupported, pending, missing or lost events are absent. Separate publication UUIDs count separately even for duplicate payloads; source IPs can represent NATs, proxies or laboratory peers. Time, retention, logging, skew, backfill and capture gaps limit interpretation. Decide authorized evidence access, retention, service vocabulary and reporting of ingestion gaps in later work.

Run the focused Vitest file and typecheck, then build. With the existing database running, run the built `dist/modules/intelligence/verify.js` in the `worker-verification` container with the built `dist` mounted read-only; it uses the restricted application role and rolls back all synthetic records. It does not change historical evidence.

Validation on 22 December 2026: the focused Vitest file passed 2 tests, TypeScript typecheck and production build passed, and the PostgreSQL verifier passed with synthetic inserts rolled back. The verifier covers aggregation, missing fields, combined filters, inclusive/exclusive boundaries, distinct addresses, empty results, authenticated attribution and both scope exclusions. No migration was needed.

## Cross-honeypot correlation (Stage 7.2)

`CorrelationRepository.correlate` is an internal, read-only operation using the same validated analysis filters, explicit scope, trusted attribution and occurrence/receipt fallback as statistics. It requires both `from` and `to`, with a half-open interval of at most 31 days, and an integer `windowSeconds` from 1 to 86,400. The query excludes null source IPs and returns only common normalized fields and publication IDs, with no raw payload, attributes, credentials or message. Source IPs are compared as PostgreSQL host addresses. The shared selection runs in one SQL statement and uses parameters and the existing application SELECT permissions.

For each IP, order selected events by analysis time and then publication UUID. Starting with its earliest unassigned event, form a half-open window `[first event, first event + windowSeconds)`, assign all events in that interval to the window, and repeat from the next unassigned event. This anchors each group to its first event, so a chain of closely spaced events cannot extend a group indefinitely. Windows are non-overlapping and anchored to the filtered selection: changing the analysis range or filters can change group boundaries. Two nearby events on opposite sides of a boundary will not necessarily appear together. Return a window only when it contains at least two distinct authenticated instance IDs; two types on the same instance do not meet that requirement. Results are ordered by first event time and publication UUID, and evidence within each group uses the same ordering. Analysis times are returned in UTC with microsecond precision; `from` and `to` in each result are the first and last observed event times, not the window's exclusive bound.

Each result describes potentially related events, giving the IP, observed range, count, authenticated instances and types, observed categories, available non-null protocols, and chronologically ordered evidence with publication IDs. The factual summary counts events and instances; it does not infer identity, intent or attribution. As in statistics, a protocol is not necessarily an application service. IP sharing, NAT, proxies, spoofing, lab network addresses, clock skew, receipt fallback, incomplete capture and duplicate publications limit the meaning of a correlation. Excluding known tests is not proof of operational or malicious origin. Publication IDs permit authorized evidence lookup but do not grant access.

The query fetches at most 5,001 matching events with non-null IPs; if more than 5,000 match, the operation fails and the caller must narrow its filters. This avoids silently returning incomplete groups or evidence and caps in-memory output. It is not pagination, and filtering can change window membership. The database may still need to scan or sort more rows before enforcing the limit; measure plans and consider indexes or a scalable analysis strategy as data grows. No schema change or index was needed for this MVP stage.

Validation: the focused correlation and shared-filter tests passed (5 tests), followed by typecheck and build. A separate PostgreSQL verifier used the restricted application role and rolled back its synthetic records. It checked cross-type instance attribution, independent IPs, microsecond and exact window boundaries, receipt fallback, missing IPs, synthetic-source exclusion, combined filters and UUID tie ordering. The existing statistics PostgreSQL verifier also passed after extracting shared selection logic. To repeat the correlation check after building, run `docker compose -f infrastructure/compose.yaml --profile worker-verification run --rm --no-deps --volume "${PWD}/backend/dist:/app/dist:ro" --entrypoint node worker-verification /app/dist/modules/intelligence/verify-correlation.js` from the repository root in PowerShell.

## Failed-authentication detection and alerts (Stage 7.3)

This was the first rule. It is now one of 30 in the [rule engine](#rule-engine).

The internal detection module is invoked explicitly; it is not connected to the worker, a scheduler or an API. Since Stage 7.4 the worker applies the latest settings revision automatically, and since Stage 10.1 an administrator can view and change the settings through the [web API](web-api.md), and since Stage 10.4 on the [detection rules page](frontend.md#detection-rules). Migration 4 creates append-only rule revisions, alerts and ordered evidence links. It seeds enabled revision `00000000-0000-4000-8000-000000000001` with a threshold of five events and a 60-second window. These are configurable MVP defaults, not values mandated by the SRS. `createRuleRevision` validates and persists a new immutable revision; an evaluator must explicitly select its revision. Thresholds must be integers from 2 to 100 and windows from 1 to 86,400 seconds. Revisions can be disabled. There is no management interface or automatic choice of latest revision in this stage.

The only recognized failure is a normalized `authentication` event with original type `cowrie.login.failed` and authenticated honeypot type `cowrie`. Cowrie success, unknown outcomes, OpenCanary login attempts and other event types are not failures. This explicit allowlist is grounded in the [adapter documentation](event-normalization.md#cowrie-adapter-stage-62); OpenCanary's documented attempt types do not establish a failed outcome. Missing source IPs are excluded. Evaluation requires an explicit analysis scope and a half-open analysis range of at most 31 days; it applies the same validated filters, scope exclusions and occurrence-time/receipt-time fallback as statistics. It rejects selections over 5,000 matching failed events instead of persisting incomplete results.

For each authenticated instance and source IP, sort by analysis time and publication UUID. Form non-overlapping windows anchored to the first unassigned event, inclusive at the start and exclusive at `first + windowSeconds`. At least the threshold number of failures in a window triggers one alert; only the first threshold events are used as triggering evidence. Remaining events in that anchored window do not create another alert. This prevents indefinite chaining and bounds evidence, but may miss a pattern straddling a window boundary. Changing the analysis range or filters can alter anchoring and produce different evidence. Delayed arrival, skew and receipt fallback can affect grouping.

An alert records its rule revision and settings snapshot, `medium` MVP severity, explicit analysis scope, detection time, observed first and last evidence times, authenticated instance/type, source IP and an ordered list of publication IDs. The normalized-event foreign keys link evidence back to raw evidence through the existing relationship. The alert description states the observed failed-authentication count and that the pattern may warrant investigation; it includes no credentials, raw payloads or unrestricted messages. IP addresses may represent NATs, laboratory clients or proxies and do not establish attacker identity, intent or compromise.

Alert identity is enforced by a unique constraint on rule key, analysis scope, threshold, window size and ordered triggering publication IDs. Re-evaluating the same evidence with the same scope and settings, including under a different revision with identical settings, does not create another alert. A different scope, settings or evidence set can create a separate alert; this is not a general incident-deduplication policy. The first revision associated with an identical detection remains recorded. The `all` scope can include test and other records; `exclude-known-test` still has uncertain provenance and is not a guarantee of operational origin. Both scope labels remain on persisted alerts.

`DetectionRepository.evaluate` writes each alert and its ordered evidence links in one database transaction; any write error rolls the entire evaluation back. The lower-level `evaluateInTransaction` requires its caller to manage the transaction. The application role receives SELECT and INSERT only on the three new tables, with no UPDATE or DELETE; it is the existing shared application role, so a dedicated detection identity and stronger database-enforced evidence-array/link consistency are future hardening decisions. Database constraints check revision and evidence references, allowed scope/severity, ranges, and duplicate identities. The application constructs and inserts the evidence array and links together. Counts are based on publications, so duplicate publications can inflate a pattern. Evaluation currently scans and sorts the bounded selection; revisit indexing and batching if data volume grows.

Apply migration 4 through the existing administrative migration container before invoking detection. The migration uses the existing ledger and lock, does not modify historical evidence, and can be repeated. A built `dist` can be checked with `docker compose -f infrastructure/compose.yaml --profile worker-verification run --rm --no-deps --volume "${PWD}/backend/dist:/app/dist:ro" --entrypoint node worker-verification /app/dist/modules/intelligence/verify-detection.js` from the repository root in PowerShell. This verifier uses the restricted app role and rolls back its synthetic events, revisions and alerts.

Validation on 22 December 2026: focused detection and shared-intelligence tests passed (10 tests), followed by typecheck and build. Migration 4 was applied twice to the existing local PostgreSQL service. The restricted-role verifier passed with all synthetic events, revisions and alerts rolled back; it checked seeded defaults, invalid settings, successful and ambiguous events, threshold behavior, scope, evidence foreign keys, duplicate persistence and UPDATE denial. A focused test also checks transaction rollback after an evidence insertion failure. No worker was recreated or connected to detection.

## Automated analysis (Stage 7.4)

After migration 5, each newly inserted normalized row receives a durable pending marker and enqueue timestamp as column defaults. Existing rows remain null and are not automatically backfilled. A separate loop in the existing worker polls the partial pending index; normalization commits and broker acknowledgments never wait for rule evaluation. The loop processes at most 25 events per batch in individual transactions, retries failures with bounded exponential delays of 5 to 30 seconds, and continues polling after restart. A transaction-scoped advisory lock serializes automatic evaluation across worker processes. The normalized row is locked while its analysis state, any alert and evidence links are committed together; a crash or failure rolls back the marker and work, so a later poll retries it. Only the bookkeeping column receives UPDATE permission on normalized evidence; event fields remain immutable to the application role. Analysis history and per-stream state use dedicated tables and a stream/time index, avoiding a scan of all normalized history on each poll.

The fixed automatic scope is `exclude-known-test`. To avoid silently generating historical alerts, migration 5 records an activation time: only events received at or after that time are eligible, even when older raw events are normalized or backfilled later. Pending ineligible, disabled-rule, missing-IP and non-failure events are marked complete without an alert. The scope still cannot identify every test event, so automatic results must not be described as confirmed operational attacks. The latest persisted revision by creation time and UUID is selected when each event is processed, not when it was received. New revisions start fresh streams: earlier processed events do not contribute to the new revision; events processed while disabled do not later count. A backlog can therefore be evaluated under a newer setting than the one present at ingestion. Manual Stage 7.3 evaluation retains its documented anchored-window behavior and remains separate from the automatic rolling method.

For each enabled rule revision, authenticated instance and source IP, automatic analysis maintains the latest observed analysis time. A non-late failed event is evaluated against processed failures in `(event time - window, event time]`; exact lower-bound events are excluded. Upon reaching the threshold, the latest threshold events in that rolling interval, ordered by time and publication UUID, become immutable alert evidence. The stream then remains active while each next non-late failure arrives less than one full window after the previous latest event. Further failures during an active stream generate no additional alert. A gap of at least one full window ends that detection instance; a later threshold can generate a new alert. Persisted stream state and the Stage 7.3 unique constraint suppress replay duplicates, while the settings revision and evidence snapshot remain on each alert. The existing analysis-time occurrence/receipt fallback applies.

An event whose analysis time is earlier than the latest already processed time for its stream is recorded but does not itself trigger or reset an alert; it can contribute to a later non-late event's rolling window. This avoids reopening old streams or flooding alerts after out-of-order arrival but may miss a threshold completed only by late events. Database transaction commit order, source clock skew, duplicate publications, lost ingestion events and delayed normalization can all affect results. Long sustained activity stays one detection instance and can suppress later qualifying bursts until a quiet gap. Progress and state are durable, not an exactly-once or complete-detection guarantee. The shared application database role now has narrowly scoped bookkeeping UPDATE access; a separate detection role and retention policies for analysis state remain future work.

### Future timestamps

Automatic analysis uses the receipt time instead when an event is dated more than 5 minutes after it was received (`MAX_FUTURE_SKEW_SECONDS`). Otherwise one event from a wrong clock would make every later event from that source IP and honeypot look late, and none could alert. A clock up to 5 minutes ahead is still accepted, so it can delay alerts by at most that long. The original timestamp stays in the raw and normalized records; the replaced time is used in analysis state and in an alert's observed range. Statistics, correlation and manual rule evaluation still use the original occurrence time. Stream state written before this rule is not corrected; the laboratory database had none.

### Status and operation

The worker's existing `/ready` continues to report ingestion readiness independently. Its loopback-only `/analysis` reports `starting`, `ready`, `waiting`, `backoff` or `stopped`, with the worker state. It returns 503 unless `ready`; `waiting` means analysis is idle because the worker or its database is not ready. `ready` means the worker is ready and the most recent poll completed without an error, not that a backlog is empty or every alert was produced. Analysis logs contain only fixed status messages, not event content. A persistent bad event or configuration/database error can keep analysis in backoff while ingestion continues; investigate status, migration state, database health and rule configuration before resuming. No event payload or credential needs to be printed for this check. The worker uses its existing pool, networks and resource limits; analysis contention can still affect performance. Analysis state currently grows with processed failures and streams, so retention and capacity monitoring need later design.

Apply migration 5 with the existing database migration procedure before deploying the rebuilt worker. Deploying the new worker is a separate operational action; do not reset queues, collector offsets or volumes. On an upgraded worker, check `/analysis` from its loopback namespace and verify `/ready` separately. Pending post-migration rows will be processed when that worker starts. Historical rows are not queued. To run the focused PostgreSQL check after building, use the worker-verification container with a read-only `dist` mount and entrypoint `node /app/dist/modules/intelligence/verify-automatic.js`; all its synthetic changes are rolled back.

Stage 7.4 validation on 22 December 2026: nine focused automatic-analysis, detection and worker-health tests passed, followed by typecheck, build and Compose configuration validation. Migration 5 was applied and repeated on the existing local PostgreSQL database. The restricted-role PostgreSQL verifier passed using a rolled-back synthetic transaction, covering rolling boundaries, threshold crossings, subsequent and late attempts, quiet-gap rearming, rollback/retry, rule changes, scope exclusion, evidence links and normalized-event field permissions. Existing running worker containers were not rebuilt or recreated, so automatic processing is not active in them; the database schema was updated and newly normalized rows are marked pending for a future upgraded worker.

## Rule engine

Since 23 December 2026 the worker compares every new event with 30 fixed rules instead of one. The rules are written in [`rules.ts`](../backend/src/modules/intelligence/rules.ts). An administrator can switch each one on or off and change its number and time window on the [website](frontend.md#detection-rules), but cannot change what it looks for. The earlier rule for repeated failed logins works as before. Where the older sections of this page speak of "the rule", they describe that one.

### Kinds of rules

| Kind | An alert is raised when | Example |
| --- | --- | --- |
| Count | enough matching events come within the window. Often one is enough | 5 failed logins within 60 seconds |
| Different values | enough different values come within the window | 10 different user names within 300 seconds |
| Sequence | one event follows enough earlier ones | An accepted login after 3 failed ones |

### The rules

| Rule | Severity | Raised by, unless changed | What it does |
| --- | --- | --- | --- |
| **Password attacks** | | | |
| Repeated failed authentication | Medium | 5 failed logins within 60 seconds | Counts failed Cowrie logins from one source IP on one honeypot. An alert is raised when the threshold is reached within the time window. Further failures belong to the same alert until none arrive for a full window. |
| Slow password guessing | Medium | 20 failed logins within 3,600 seconds | Counts failed Cowrie logins over a long time, to find guessing that is too slow for the rule for repeated failures. A fast attack with enough failures can meet both rules. |
| Many user names tried | Medium | 10 different user names within 300 seconds | Counts the different user names that one source IP uses to log in to Cowrie. Repeating a name does not count. |
| Password list used | Medium | 10 different passwords within 300 seconds | Counts the different passwords that one source IP tries on Cowrie. Repeating a password does not count. |
| Default credentials tried | Low | 1 login with default credentials | Finds logins by SSH, web or FTP with a well-known default pair, such as admin and admin. |
| **Access gained** | | | |
| Login accepted after failures | High | An accepted login after 3 or more failed logins within 600 seconds | Finds an accepted Cowrie login that follows several failed ones from the same source IP. |
| Login accepted | Medium | 1 accepted login | Finds every accepted Cowrie login. Nobody has a normal reason to log in to a honeypot. |
| File stored on the honeypot | High | 1 stored file | Finds files that a visitor downloaded, uploaded or wrote in the simulated system, as recorded by Cowrie. |
| **Scanning** | | | |
| Burst of SSH connections | Low | 20 connections within 60 seconds | Counts connections to Cowrie, whether or not a login follows. |
| SSH scanning or attack tool | Low | 1 connection by a known tool | Compares the name that an SSH client gives itself with known scanners and with libraries that automated tools often use. |
| Several honeypots contacted | Medium | 2 different honeypots within 3,600 seconds | Finds one source IP that contacts different honeypots. It is the only rule that counts all honeypots together. |
| System information collected | Medium | 3 different information commands within 300 seconds | Counts the different commands that show what the system is, such as uname, whoami or reading /proc/cpuinfo. Several of them in one line count as one. |
| **Web and FTP** | | | |
| Repeated web logins | Medium | 5 web logins within 60 seconds | Counts logins on the OpenCanary web page, which never accepts one. |
| Repeated FTP logins | Medium | 5 FTP logins within 60 seconds | Counts logins on the OpenCanary FTP service, which never accepts one. |
| Burst of web requests | Low | 60 web requests within 60 seconds | Counts requests to the OpenCanary web page. OpenCanary does not record requests for pages that do not exist. |
| Web scanning tool | Medium | 1 request by a known tool | Compares the name that a web client gives itself with known scanning and attack tools. |
| Injection attempt | High | 1 request with attack text | Looks in user names, passwords and web client names for text that tries to change a database query, run a script or trigger a known weakness, such as Log4Shell or Shellshock. |
| **Commands** | | | |
| Download command | High | 1 download command | Finds commands that fetch a file from another system, such as wget, curl or tftp. |
| Attempt to run a stored program | High | 1 execution command | Finds commands that make a file executable, start one from the current or a temporary folder, or pass text directly to a shell. |
| Attempt to open a remote shell | High | 1 remote shell command | Finds known ways to connect a shell to another system, such as /dev/tcp, nc -e or a socket in a script. |
| Attempt to start automatically | High | 1 autostart command | Finds commands that make a program start by itself, through cron, services or login scripts. |
| Attempt to add an SSH key | High | 1 SSH key command | Finds commands that write to the list of SSH keys that may log in. |
| Attempt to change accounts | High | 1 account command | Finds commands that add or change users, passwords or administrator rights. |
| Attempt to read credentials | High | 1 credential command | Finds commands that name files with accounts, password hashes, private keys, cloud credentials or old commands. |
| Attempt to remove traces | High | 1 trace removal command | Finds commands that clear the command history or delete or empty log files. |
| Attempt to switch off protection | High | 1 command against protection | Finds commands that clear firewall rules or stop security and logging services. |
| Cryptocurrency mining | High | 1 mining command | Finds names of known mining programs and addresses of mining pools in commands. |
| Destructive command | High | 1 destructive command | Finds commands that delete a whole system folder, overwrite a disk or exhaust the system. |
| Botnet check | High | 1 botnet command | Finds BusyBox called with an invented name in capital letters. Mirai and similar malware use the answer to recognize a real device. |
| Attempt to reach other systems | High | 1 command against other systems | Finds commands that log in to or scan other systems, such as ssh, telnet or nmap. |

### How it works

- **One event can meet several rules.** Each rule keeps its own state and raises its own alert.
- **One source IP on one honeypot.** Every rule counts them separately, except "Several honeypots contacted".
- **One alert for one activity.** While an alert is active, more of the same belongs to it. After a full time window without a matching event, the next one can raise a new alert.
- **Test activity is left out**, as before.
- **Not in retrospect.** Events are analysed once, when they arrive. A rule that is switched on or changed looks only at events from then on.
- **A change is a new revision.** Each rule has its own history, and an alert keeps the settings that raised it.
- **No captured text in alerts.** The description names the rule and the numbers. To compare different values, the analysis state keeps a SHA-256 digest instead of the user name, password or command.

An alert says what was observed and what it may mean. It never proves who was responsible or what they wanted.

### Database

Migration 11 allows several rules in the existing tables: `detection_rule_settings` accepts other rule keys, thresholds from 1 and three severities, and `analysis_events` holds an event once for each rule, with `step` and `value_sha256`. After the migrations, the migration command adds the default settings of every rule that has none, so a rule added later needs no new migration. No permission changed. Existing alerts, events and settings stay as they are.

Apply the migration before starting the new worker or web API, because both need the settings of all rules. The older versions still work on the new schema and then use only the first rule.

### Limits

- **Only what the honeypots record.** OpenCanary does not log requests for unknown pages, so there is no rule for searched paths.
- **Known patterns only.** An attacker who disguises a command, for example with encoding, can pass a command rule. The other rules still apply.
- **The first 4,096 characters** of a text are examined, which bounds the work for each event.
- **At most 2,000 earlier events** are compared for each event and rule.
- **"Several honeypots contacted" cannot be shown in the laboratory**, because each honeypot has its own isolated network and a client has another address on each. It is tested with synthetic events.

### Verification

| Check | Result on 23 December 2026 |
| --- | --- |
| `rules.test.ts`: examples that must and must not match for every rule, limits, very long text | Passed |
| `verify-rules.ts` on an isolated PostgreSQL: raw events of each honeypot pass through normalization and analysis. For all 30 rules: nothing below the threshold, one alert with the right severity and evidence, no second alert for the same activity, nothing while switched off | Passed, rolled back |
| Migration from version 10 with the image in use, then twice with the new one | Passed |
| `verify_worker.py`: the [break-in of the demo](demo.md#the-attack-commands) against a disposable Cowrie, through the real worker | Passed: 48 real Cowrie events raised 7 alerts from 7 rules |
| `web/verify.ts`: the rules, their history and alert filters over HTTP | Passed |
| Browser tests: list, switches, filter and alerts of other rules, on a laptop and a phone | Passed |

Checking a new rule found one mistake, which was fixed: a login without any password counted as one with an empty password, and so as default credentials.

The live laboratory was updated on 23 December 2026, after a backup: migration 11 was applied and the worker, web API and ingestion service were replaced. All 366 raw events, 359 normalized events and 3 alerts were kept, and all 30 rules are on. Afterwards both honeypots passed an assessment with 15 of 15 checks. The break-in was not run there.

To repeat the PostgreSQL check after building, start the isolated project and run, from the repository root:

```powershell
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps --user 0:0 --entrypoint sh verify -c "mkdir -p /run/postgres; printf phase75-synthetic-app >/run/postgres/app-password; exec node /app/dist/modules/intelligence/verify-rules.js"
```

## End-to-end validation and Phase 7 closure (Stage 7.5)

The live worker was rebuilt and recreated with the Stage 7.4 code on 22 December 2026; no other operational service was recreated, and no queue, volume, credential or collector offset was reset. This supersedes the Stage 7.4 note that automatic processing was not yet active. Every compiled file in the running container matched a fresh build of the Phase 7 source by SHA-256.

### Known-test scope

Six live controlled interactions (two Cowrie, four OpenCanary) passed through the operational pipeline after activation. Their exact publication IDs are now excluded by `exclude-known-test`, in addition to the existing exclusions; nothing was removed from the scope. A list of IDs in the query does not scale, so later tests use [test activity labels](assurance.md#test-activity-labels) instead.

### Isolated verification

Alert tests run only in the separate `hia-phase75-isolated` Compose project, which has its own temporary PostgreSQL and RabbitMQ, synthetic credentials and no connection to the operational project. Its database and queue are held in memory and are lost when those containers stop. No test alert was created in the operational database.

- `verify-phase75.ts` uses synthetic events and in-process consumers to check threshold, continuation, replay, quiet-gap, statistics and correlation behavior.
- `verify_worker.py` runs the actual worker container and a disposable Cowrie using the laboratory configuration. It wraps exact Cowrie JSON log lines from genuine rejected SSH logins in raw envelopes and publishes them to the isolated broker. This bypasses Fluent Bit and HTTPS ingestion, which were validated in earlier phases. It removes its own containers, broker user, queue and exchange, and leaves its uniquely named database rows.

From the repository root, with a current `hia-backend:phase-4` image and a built `backend/dist`:

```powershell
docker compose -f infrastructure/phase75/compose.yaml up -d --wait postgres rabbitmq
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps migrate
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps verify
python infrastructure/phase75/verify_worker.py
docker compose -f infrastructure/phase75/compose.yaml down
```

The last command discards the isolated evidence. `verify-phase75-live.js` is a read-only check of the six live records and only applies to this laboratory database.

### Results - 22 December 2026

| Check | Result |
| --- | --- |
| 5 qualifying failures received before activation, normalized now | Marked processed, 0 alerts, no analysis state |
| 4 genuine Cowrie failures | 0 alerts |
| 5th failure within 60 seconds | 1 alert with 5 ordered evidence links |
| 3 further failures | Still 1 alert |
| Worker restart and redelivery of all 8 events | Still 1 alert |
| Worker killed with 2 rows pending and 3 messages queued | All 5 analyzed after start |
| Second burst after a 60-second quiet gap (the same 5 events) | Exactly 1 new alert, 2 in total |
| Statistics and correlation, one shared source IP | 8 Cowrie and 1 OpenCanary event; 1 group with matching evidence |

The first alert's scope, threshold, window, severity, source IP, observed range and evidence matched the source events. The OpenCanary event in the correlation check was synthetic.

In the operational database, migrations 1 to 5 are applied. All 64 rows normalized before migration 5 remain unqueued, no event received before activation was queued, all 7 later rows are processed, and there are 0 alerts. No failed login has yet passed through the operational pipeline since activation, so live alert creation has not been observed.

All 154 backend tests, typecheck, build and Compose validation for the main, dual and isolated configurations passed sequentially.

### Invalid messages

During Stage 7.5 an invalid or conflicting message still paused the worker and blocked later events. That was fixed afterwards; see [message quarantine](event-ingestion.md#message-quarantine).

### Remaining limitations

- Future source timestamps no longer silence a stream; see [future timestamps](#future-timestamps).
- Sustained activity without a quiet gap stays one alert, and late events cannot trigger one, as described in Stage 7.4.
- Analysis state has no retention policy, and there is no alert or statistics API yet.
- Sustained load, complete capture and exactly-once processing remain unverified.

## Quarantine and future-timestamp fix - 22 December 2026

`verify_worker.py` ran the rebuilt worker container in the isolated project and passed. No bad message was sent to the live queue.

| Check | Result |
| --- | --- |
| 5 rejected messages (3 invalid, 1 conflict, 1 unpersistable), each followed by a valid event | All 5 quarantined with exact bytes; all 5 valid events stored; the original of the conflict unchanged |
| Redelivery of the 5 messages, with a worker restart | No additional quarantine rows |
| Quarantine insert permission removed | Message kept on the broker, `/analysis` 503 `waiting`; completed after recovery |
| Database paused, then broker connections closed | Events retried and stored, none quarantined |
| Application role reads content, updates or deletes | Permission denied |
| Event dated 10 years ahead, then real failures | Original timestamp kept, 1 alert |

The Stage 7.5 detection, restart and crash checks passed again in the same run, as did the older PostgreSQL and broker verifiers in the isolated project. All 160 backend tests, typecheck, build and Compose validation passed sequentially.

Migration 6 was then applied to the live database and only the worker was recreated. It is healthy with 0 quarantined messages. All existing records, the queue and its arguments, volumes and other containers were unchanged.
