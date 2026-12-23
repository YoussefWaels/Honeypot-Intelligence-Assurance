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

## Not tested

- Outages longer than 2 minutes, abrupt kills, a full 32 MB buffer (which discards the oldest events) and log rotation during an outage.
- A request that the backend refuses permanently, such as one above 8 MiB, is still not retried; see [event ingestion](event-ingestion.md).
- Load with several honeypot sources above 10 events per second.
