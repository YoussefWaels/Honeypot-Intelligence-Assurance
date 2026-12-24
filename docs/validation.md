# Final validation (Stage 11.1)

Measured on 23 December 2026 on the development laptop, using a disposable copy of the whole pipeline: the same Compose files, limits, collectors and network rules, with its own project name, volumes and synthetic credentials. The live system received no load or failures. It ran beside the copy on the same 2 CPUs and 2 GB of Docker memory in the first run, and was stopped during the final outage tests and the website speed test.

## Results

| Requirement | Target | Result | |
| --- | --- | --- | --- |
| NFR-PERF-01 | 10 events per second for 5 minutes, 95% stored within 5 s of receipt | 3,000 sent, 3,000 stored, 0 missing, 0 duplicates, 100% within 5 s. 50%: 0.06 s, 95%: 0.22 s, maximum: 1.01 s | Pass |
| NFR-PERF-02 | 10,000 events, 95% of common requests within 3 s | 10,051 events, 352 requests, 100% within 3 s. Maximum: 2.52 s | Pass |
| NFR-REL-01 | One stopped honeypot does not affect the other or the website | Each stopped in turn. The other kept answering and its events were stored, all website requests succeeded, and collection resumed after the restart | Pass |
| NFR-REL-02 | Collection resumes after each service is stopped and restarted | It resumed every time, with 0 missing and 0 duplicates after a correction. The first run **lost events**; see below | Pass, after a fix |
| DC-FR-07 | Bad events are isolated | 3 invalid records refused by index and the valid ones of the same batch stored; 3 invalid broker messages quarantined; 2 events that cannot be normalized recorded as failures; later valid events stored | Pass |
| NFR-SEC-02 | Honeypots cannot reach the database, broker or web API | No connection from either honeypot, by name or address, also not to the backend, the host or the internet. Clients on each service's own network could connect, so the services were reachable | Pass |

Times run from receipt by the backend until the worker wrote the normalized event. From the log line until then: 95% within 1.05 s, maximum 2.49 s.

## Stopped services (NFR-REL-02)

One service at a time was stopped while 4 events per second arrived, and then started again. The first run lost events, so the collectors were corrected and every test was repeated on a fresh copy.

| Stopped | For | Sent | Missing, first run | Missing, final | Duplicates | New events stored after restart | Website meanwhile |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Backend | 30 s | 280 | **32** | 0 | 0 | 2.2 s | Worked |
| Backend | 120 s | 640 | Not run | 0 | 0 | 3.4 s | Worked |
| RabbitMQ | 30 s | 280 | **74** | 0 | 0 | 25.1 s | Worked |
| PostgreSQL | 30 s | 280 | 0 | 0 | 0 | 8.2 s | Error 500, then recovered by itself |
| Worker | 30 s | 280 | 0 | 0 | 0 | 6.1 s | Worked |

The last three columns are from the final run.

**Cause of the loss.** Both collectors used `Retry_Limit 10`. With waits of at most 5 seconds, the retries ended after about 30 seconds, and Fluent Bit then discarded the events (`cannot be retried`).

**Correction.** Both collectors now use `Retry_Limit no_limits`, bounded by their 32 MB buffers. Neither discarded anything in the final run. The other pipeline tests (NFR-PERF-01, NFR-REL-01, DC-FR-07 and NFR-SEC-02) were run before this correction and were not repeated. New events are delivered first and the waiting ones follow: after the 120-second outage the last event was stored about 4 minutes after it was logged.

## Website speed (NFR-PERF-02)

16 common requests, each 20 times, and then a mix of them from 4 users at the same time, on 10,051 synthetic events with the live service's limits. The slowest request alone was the overview of all time (95%: 0.70 s). With 4 users at once, the median was 0.89 s, 95% 2.12 s and the maximum 2.52 s. The totals matched the database. Memory peaked at 52 of 128 MiB.

## Test labels

The last two live assessments before this stage stored 8 events (7 Cowrie, 1 OpenCanary). All 8 are labelled test activity and none counts as operational. Each assessment also stores 2 label records, 4 in total, which is the likely source of an earlier count of 4. No label or code was changed.

## Repeat

Build the images `hia-backend:validation` and `hia-web:validation` from the current source, then:

```powershell
docker build -t hia-backend:validation backend
docker build -t hia-web:validation --target web --build-context frontend=frontend backend
python infrastructure/validation/lab.py up
python infrastructure/validation/lab.py load
python infrastructure/validation/lab.py outage rabbitmq
python infrastructure/validation/lab.py outage backend-ingestion --seconds 120
python infrastructure/validation/lab.py honeypots
python infrastructure/validation/lab.py bad-events
python infrastructure/validation/lab.py resend
python infrastructure/validation/lab.py isolation
python infrastructure/validation/lab.py down
```

For NFR-PERF-02, build the website image as `hia-web:phase-10` and run `python infrastructure/phase75/verify_web.py --performance`.

## Closing checks

| Check | Result |
| --- | --- |
| Backend tests, typecheck and build | 445 passed; both succeeded |
| Frontend tests, typecheck and build | 85 passed; both succeeded |
| Browser tests on an isolated database | 17 passed |
| Compose configuration (main, dual and isolated) | Valid |
| Live collectors after the correction | Same credentials, volumes and offsets; nothing was read again |
| Live event collection | OpenCanary events stored; a labelled Cowrie test event stored and normalized in 0.8 s; the Cowrie assessment passed all 15 checks |

## Honeypots from the website and automatic deletion

Added on 24 December 2026 and tested on a new copy of the pipeline, beside the live system.

| Requirement | Test | Result | |
| --- | --- | --- | --- |
| HM-FR-07 Start, stop, restart | Each action requested on the website's API and carried out by the runner | The honeypot stopped answering and answered again, the other one was not affected, and a stopped honeypot stayed stopped after a restart of the laboratory | Pass |
| HM-FR-08 Templates | One honeypot from each of the 4 templates | Each has its own isolated network, the limits of the laboratory honeypots, and passed all 15 assessment checks | Pass |
| No events lost | 1,500 events written to a laboratory honeypot's log while honeypots were created and removed | 1,500 stored, 0 missing, 0 duplicates. The latest was stored after 2.6 s | Pass |
| HM-FR-09 Remove | Removal of added and laboratory honeypots, with the backend running and stopped | Nothing remained but the events. Removal was refused while events were not delivered. The laboratory honeypot could be brought back | Pass |
| Failed creation | A honeypot that never answers, and an interrupted creation | Everything it had made was deleted | Pass |
| NFR-DATA-03 Deletion | On an isolated database, as the restricted roles | Only old events went. Alert evidence, alerts, assessments and events waiting for analysis stayed. Neither the website nor the worker could delete directly | Pass |

Creating took 35 to 50 seconds and removing 26 to 40 seconds. When the laptop was busy with other tests, they took up to 134 and 85 seconds.

```powershell
python infrastructure/validation/lab.py up
python infrastructure/validation/manage_honeypots.py stop
python infrastructure/validation/manage_honeypots.py create
python infrastructure/validation/manage_honeypots.py failures
python infrastructure/validation/lab.py down
```

The backend has 536 tests, the frontend 118 and the browser 20. All passed.

## After the code review

Repeated on 24 December 2026 after the [review of all code](#changes-of-the-review), on new copies of the pipeline beside the live system. Docker had 6 GB of memory and 2 CPUs.

| Requirement | Result | |
| --- | --- | --- |
| NFR-PERF-01 Load | 3,000 sent, 3,000 stored, 0 missing, 0 duplicates, 100% within 5 s. 50%: 0.11 s, 95%: 0.50 s, maximum: 1.99 s | Pass |
| NFR-PERF-02 Website speed | 10,051 events, 352 requests, 100% within 3 s. Maximum: 2.20 s | Pass |
| NFR-REL-01 One honeypot stopped | The other kept answering and its events were stored, and the website answered every request | Pass |
| NFR-REL-02 One service stopped for 30 s | 0 missing and 0 duplicates each time. See the table below | Pass |
| DC-FR-07 Bad events | All isolated, valid events stored | Pass |
| DC-FR-08 Repeated events | Both collectors read and sent their whole logs again (62 KB). Nothing was stored, counted or quarantined twice, and new events were still stored | Pass |
| AI-FR-06 Source summary | The summaries of 4 addresses agreed with the database. An address that was never seen has 0 events | Pass |
| NFR-SEC-02 Isolation | No connection from either honeypot | Pass |
| HM-FR-07 to 09 Honeypots from the website | Start, stop and restart; one honeypot from each template with all 15 checks passed; removal; failed and interrupted creations. 1,500 events written meanwhile, all stored once | Pass |
| Assessments | Healthy, insecure and interrupted honeypots, collection gaps, log rotation and requests were reported correctly | Pass |
| Rules through the real worker | 48 events of a real break-in into a disposable Cowrie raised 7 alerts from 7 rules. Nothing was lost or repeated when the worker, broker and database were interrupted | Pass |
| Backup | The latest backup restored into a copy: 1,533 rows of 17 tables identical, nothing read twice, new events stored | Pass |

| Stopped | Sent | Missing | Duplicates | New events stored after restart | Website meanwhile |
| --- | --- | --- | --- | --- | --- |
| Backend | 280 | 0 | 0 | 4.5 s | Worked |
| RabbitMQ | 400 | 0 | 0 | 31.0 s, most of it its own start | Worked |
| PostgreSQL | 400 | 0 | 0 | 14.8 s | Error 500, then recovered by itself |
| Worker | 400 | 0 | 0 | 21.6 s | Worked |

The backend, PostgreSQL and worker times were measured while other tests ran on the same 2 CPUs, so they are longer than in the first validation. After an outage the backend accepts two waiting batches at a time and refuses the rest until they are sent again. The last of the waiting events was therefore stored about 2 minutes after it was logged.

**Runs that were repeated.** These runs failed or gave no result because of the way they were started or a fault in the test tool. All passed without a change to the application:

- The log rotation check and the recovery time of RabbitMQ, when other tests slowed the laptop. RabbitMQ then needed 71 s to start. Every event was still stored.
- The worker test, which needs new services but was started on used ones.
- Creating honeypots, twice. First, the bad-events test had left quarantined messages on the same copy and the assessment rightly warned about them, so use a new copy after `bad-events`. Then `lab.py down` had left honeypots created on the website behind, which disturbed the next copy. It now removes them and reports anything that is left.

The outage test now sends events for 70 s after the outage instead of 40 s, so that the recovery of RabbitMQ can be measured.

| Automated tests | Result |
| --- | --- |
| Backend | 544 passed |
| Frontend | 124 passed |
| Browser | 20 passed |
| Database verifiers on an isolated PostgreSQL | All 12 passed |
| Upgrade of the live database version 12 to 13 | Same schema as a new database |

### Changes of the review

- **Rules:** `chmod` with options or `=` is found. Reading the crontab, and the words `ssh` or `sshpass` inside another command, no longer raise an alert. Stopping a service through `/etc/init.d` is found.
- **Website:** removed honeypots stay available in the filters while their events are stored, and an alert across honeypots says so.
- **Speed:** the comparison of collected events and the check of a restored backup do less repeated work.
- **Structure:** database changes, time formats, database settings and secret generation each have one place. All code is formatted automatically.

## Not tested

- Automatic deletion of a large number of events, and a deletion that runs for real after 30 days.
- Outages longer than 2 minutes, abrupt kills, a full 32 MB buffer (which discards the oldest events) and log rotation during an outage.
- A request that the backend refuses permanently, such as one above 8 MiB, is still not retried; see [event ingestion](event-ingestion.md).
- Load with several honeypot sources above 10 events per second.
