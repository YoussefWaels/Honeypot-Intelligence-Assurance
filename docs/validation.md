# Final validation (Stage 11.1)

**In progress.** NFR-PERF-02, the collector retry fix and the closing checks are still open; see [Remaining](#remaining).

Measured on 23 December 2026 on the development laptop, using a disposable copy of the whole pipeline: the same Compose files, limits, collectors and network rules, with its own project name, volumes and synthetic credentials. The live system kept running beside it on the same 2 CPUs and 2 GB of Docker memory, and received no load or failures.

## Results

| Requirement | Target | Result | |
| --- | --- | --- | --- |
| NFR-PERF-01 | 10 events per second for 5 minutes, 95% stored within 5 s of receipt | 3,000 sent, 3,000 stored, 0 missing, 0 duplicates, 100% within 5 s. 50%: 0.06 s, 95%: 0.22 s, maximum: 1.01 s | Pass |
| NFR-PERF-02 | 10,000 events, 95% of common requests within 3 s | Not run in this stage yet | Open |
| NFR-REL-01 | One stopped honeypot does not affect the other or the website | Each stopped in turn. The other kept answering and its events were stored, all website requests succeeded, and collection resumed after the restart | Pass |
| NFR-REL-02 | Collection resumes after each service is stopped and restarted | It resumed every time, but **events were lost** when the backend or RabbitMQ was stopped. See below | Resumes, with gaps |
| DC-FR-07 | Bad events are isolated | 3 invalid records refused by index and the valid ones of the same batch stored; 3 invalid broker messages quarantined; 2 events that cannot be normalized recorded as failures; later valid events stored | Pass |
| NFR-SEC-02 | Honeypots cannot reach the database, broker or web API | No connection from either honeypot, by name or address, also not to the backend, the host or the internet. Clients on each service's own network could connect, so the services were reachable | Pass |

Times run from receipt by the backend until the worker wrote the normalized event. From the log line until then: 95% within 1.05 s, maximum 2.49 s.

## Stopped services (NFR-REL-02)

Each service was stopped for 30 seconds while 4 events per second arrived, 280 in total.

| Stopped | New events stored after restart | Missing | Duplicates | Website meanwhile |
| --- | --- | --- | --- | --- |
| Backend | 3.3 s | **32** | 0 | Worked |
| RabbitMQ | 24.2 s | **74** | 0 | Worked |
| PostgreSQL | 7.5 s | 0 | 0 | Error 500, then recovered by itself |
| Worker | 5.9 s | 0 | 0 | Worked |

**Cause of the loss.** Both collectors use `Retry_Limit 10`. With waits of at most 5 seconds, the retries end after about 30 seconds, and Fluent Bit then discards the events (`cannot be retried`).

**Trial of a fix, on the copy only.** With `Retry_Limit no_limits`, still bounded by the 32 MB buffer, the same two tests lost nothing: 280 of 280 stored, 0 missing and 0 duplicates for both. The repository template and the live collectors **still use the old setting**. The change is approved for the live collectors but not applied yet.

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
python infrastructure/validation/lab.py honeypots
python infrastructure/validation/lab.py bad-events
python infrastructure/validation/lab.py isolation
python infrastructure/validation/lab.py down
```

## Remaining

- Apply the collector retry fix to the template and the live collectors, keeping credentials and offsets, and repeat the outage tests with it.
- Measure NFR-PERF-02.
- Run the closing checks and update the live web API, which still runs the version before this stage's fixes.
- Outages longer than 30 seconds, abrupt kills and a full buffer were not tested.
