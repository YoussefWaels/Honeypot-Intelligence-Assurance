# Web API (Phase 10)

The web API serves the administrator interface: attack intelligence and honeypot assurance over HTTP, behind sign-in. It is a separate process (`backend/src/web.ts`) from event ingestion, with its own container, network and database role. It also serves the [web interface](frontend.md) at the same address.

## MVP scope

The MVP covers attack intelligence and honeypot assurance. The following SRS functions are **postponed and not implemented**:

- controlled experiments, planned as Phase 9;
- registering and editing honeypots that run elsewhere.

They are listed as [future work](srs-checklist.md#future-work). Honeypots can be [created from templates, started, stopped and removed](honeypot-management.md). The two laboratory honeypots are registered with the `register-lab` command in the [assurance guide](assurance.md#registry-and-stored-results).

| Phase 10 stage | Content | State |
| --- | --- | --- |
| 10.1 | Authentication and protected API | Done |
| 10.2 | [Frontend foundation](frontend.md) | Done |
| 10.3 | [Dashboard and event explorer](frontend.md#overview) | Done |
| 10.4 | [Intelligence and assurance pages](frontend.md#alerts) | Done |
| Redesign | [New design](frontend.md#design), CSV export (DR-FR-07) and report (DR-FR-08) | Done |

## Set up and start

From the repository root, with PostgreSQL running:

```powershell
python infrastructure/postgres/generate_web_secret.py
docker compose -f infrastructure/compose.yaml --profile web build web-api
docker compose -f infrastructure/compose.yaml --profile database-tools run --rm --no-deps database-migrate
docker compose -f infrastructure/compose.yaml --profile web up -d --no-deps --wait web-api
```

The build includes the web interface in the `hia-web:phase-10` image, which only this service uses. The other backend services keep `hia-backend:phase-4`.

The first command creates the `hia_web` database password once and refuses to replace it. `database-migrate` now needs that file.

### Create the first user

There is no default account and no sign-up. In an interactive terminal:

```powershell
docker compose -f infrastructure/compose.yaml --profile database-tools run --rm --no-deps web-user create <user-name>
```

It asks for the password twice without showing it. Use 12 to 128 characters that do not contain the user name. The password is not accepted as an argument or through a pipe. To replace a forgotten password and end that user's sessions, use `set-password <user-name>` instead of `create <user-name>`.

Every user has the one role, `administrator`. There is no command to remove a user yet.

## Security design

| Area | Behavior |
| --- | --- |
| Passwords | Argon2id (19 MiB, 2 passes, 1 lane) with a random salt, from Node.js itself. Hashed one at a time to limit memory |
| Sessions | A random 256-bit token in a cookie. The database stores only its SHA-256. A session ends after 30 minutes without a request, after 12 hours at most, on sign-out, or when the password is changed |
| Cookie | `hia_session`: `Secure`, `HttpOnly`, `SameSite=Strict`, sent only to `/api` |
| CSRF | Every change needs the session's token in `X-CSRF-Token`. Requests that change something are also refused from any other origin |
| Failed sign-ins | One answer, `invalid_credentials`, for an unknown user or a wrong password, after the same hashing work |
| Rate limit | 5 failed sign-ins per user name and 30 in total within 15 minutes, counted before the password is checked |
| Host name | Only `127.0.0.1:3100` and `localhost:3100` are answered, so another site cannot point its own name at this API |
| Access | Everything under `/api/v1` except sign-in needs a session with the administrator role, including unknown paths |
| Logs | User ID and action for sign-in, sign-out, raw event views, exports (with the number of rows), settings changes, and requests for assessments and changes to honeypots. No passwords, tokens, entered user names or captured data |

**Network.** Docker publishes port 3100 on `127.0.0.1` only, so other computers cannot connect. The container is on its own `web_lab` network and on `database_lab`. Honeypots and collectors are on neither. It has no broker credentials, ingestion secrets or Docker access.

**Database role.** `hia_web` can read events, alerts, settings, honeypots and assessments. It can add settings revisions and requests for assessments and changes to honeypots, and manage sessions. It cannot delete events, and it cannot add or change users, events, alerts or results, or read quarantined messages. The ingestion and worker role cannot read users or sessions.

**Resources.** 128 MiB of memory for the container, 0.5 CPU, at most 3 database connections and a 10-second query limit. `MALLOC_MMAP_THRESHOLD_` in the image returns the memory of each password hash to the system. Without it, up to four threads each kept about 20 MiB after sign-ins, which could exceed the limit.

The web API's connections turn off PostgreSQL's just-in-time compilation (`jit=off`). With it, the weekly summary took 6 to 10 seconds in some cases and could reach the query limit, because compiling a query costs far more here than running it. Without it, the same query took 24 to 86 ms. Other services are not affected.

## Captured data

Everything a honeypot recorded is untrusted, including user names, messages, event types and attributes. The API returns it as JSON strings with markup characters escaped, `nosniff` and a policy that blocks all content. The [web interface](frontend.md#security) shows these values as text and never as HTML, links or styles.

Event lists, details, alert evidence and exports mask credential-like values as `[masked]`:

- fields named like a password, secret, token, key, cookie or authorization;
- the password in Cowrie's login messages, and other copies of a password of four or more characters in the same event;
- URL credentials, `password=` pairs, password options, authorization headers, private keys, commands such as `chpasswd` or text piped to `passwd`, and the password options of `curl`, `mysql`, `useradd` and `usermod`;
- text typed at a password prompt.

A list masks a message exactly like the event's details do, before cutting it to 300 characters.

Masking recognizes known formats, so an unusual secret in free text can remain visible. Only `GET /events/{id}/raw` returns the exact stored text. Show it only after a deliberate action.

Operational data is the default. `includeTestActivity=true` adds [known test activity](assurance.md#test-activity-labels) and OpenCanary's [startup messages](intelligence.md#scope-and-limitations), and each response states `includesTestActivity`. Events that could not be normalized are not listed or counted.

## Using the API

- **Base path:** `http://127.0.0.1:3100/api/v1`
- **Cookies:** serve the frontend from the same origin, because there is no CORS support. During development, proxy `/api` through the development server and add its origin to `WEB_ORIGINS`.
- **CSRF token:** `POST /auth/sign-in` and `GET /auth/session` return `csrfToken`. Keep it in memory, and call `GET /auth/session` after a page reload.
- **Bodies:** JSON up to 4 KB. Unknown fields and query parameters are refused.
- **Times:** ISO 8601 with a time zone. Results are UTC. `from` is inclusive and `to` is exclusive.
- **Several values:** repeat a parameter, as in `service=ssh&service=http`. At most 20.
- **Lists:** `limit` is 1 to 100, default 50, or 20 for assessment history. Pass `nextCursor` back as `cursor`, with the same filters; `null` means the last page.

### Errors

```json
{ "error": "invalid_request", "fields": ["limit"] }
```

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | `fields` names what is wrong, without repeating values |
| 401 | `invalid_credentials` | Sign-in failed |
| 401 | `unauthenticated` | No valid session. Show the sign-in page |
| 403 | `forbidden`, `invalid_csrf_token`, `forbidden_origin` | Wrong role, missing CSRF token, or another origin |
| 404 | `not_found` | No such item or path |
| 409 | `settings_changed` | Someone changed the settings first. Load them again |
| 409 | `operation_in_progress` | This honeypot is still being changed, or another one is being created |
| 409 | `honeypot_limit_reached`, `name_in_use` | 2 honeypots were already added, or the name is taken |
| 409 | `assessment_conflict` | For example, comparing an unfinished assessment |
| 409 | `export_in_progress` | Another export is being written. Try again when it is finished |
| 413, 415 | `request_too_large`, `unsupported_media_type` | Body too large or not JSON |
| 421 | `unknown_host` | Host name not allowed |
| 422 | `selection_too_large` | More than 5,000 events to correlate. Narrow the filters |
| 422 | `export_too_large`, `nothing_to_export` | More than 10,000 events match, or none |
| 429 | `too_many_attempts` | Wait for the seconds in `Retry-After` |
| 500 | `internal_error` | Unexpected failure |

### Endpoints

| Method and path | Purpose |
| --- | --- |
| `POST /auth/sign-in` | Sign in with `username` and `password` |
| `GET /auth/session` | Current user, CSRF token and expiry. This also counts as activity |
| `POST /auth/sign-out` | End the session (204) |
| `GET /overview` | Totals, activity over time, breakdowns, 5 latest alerts and honeypot status. Optional `from`, `to`, `timeZone` |
| `GET /overview/week` | Today and the 6 days before it: events per hour, daily totals, the week before, and the same for each honeypot. Optional `timeZone` |
| `GET /events` | Events in time order. Optional `from`, `to`, `sourceIp`, `instanceId`, `eventType`, `service`, `category`, `order` (`newest` or `oldest`), `limit`, `cursor`, and `relatedTo` with `relation` |
| `GET /events/activity` | Number of matching events per hour or day. The filters of `GET /events`, and optional `timeZone` |
| `POST /events/export` | All matching events as a [CSV file](#csv-export). Changes nothing |
| `GET /event-filters` | Instances, event types and services of stored events, at most 100 of each |
| `GET /events/{id}` | One event with masked attributes, and the `alerts` that use it as evidence |
| `GET /events/{id}/raw` | The exact captured text, unmasked. Each view is logged |
| `GET /alerts` | Alerts, latest detection first. Optional `from`, `to`, `severity` (`low`, `medium` or `high`), `rule` (the key of a [rule](intelligence.md#the-rules)), `sourceIp`, `instanceId`, `limit`, `cursor`. `total` counts all that match |
| `GET /alerts/{id}` | One alert with its rule, explanation and evidence events |
| `GET /alerts/{id}/source` | Everything recorded from the alert's source IP: `events`, `failedLogins`, `firstAt`, `lastAt`, and counts by honeypot, service and event type. Services and event types are the 10 most frequent |
| `GET /source-activity` | The same for any source IP, with or without an alert. Requires one `sourceIp`; optional `from`, `to`. An address that was never seen has 0 events |
| `GET /alerts/{id}/correlations` | Related events from the same source IP across honeypots, within an hour of the alert. Optional `windowSeconds`, `limit`, `offset` |
| `GET /correlations` | The same for any range up to 31 days. Requires `from` and `to`; optional `sourceIp`, `instanceId`, `service`, `windowSeconds`, `limit`, `offset` |
| `GET /detection-rules` | All rules with their texts, limits, current settings and number of alerts |
| `GET /detection-rules/{key}/revisions` | The latest 50 revisions of one rule, newest first. The first one is in use. `truncated` shows when there are more |
| `PUT /detection-rules/{key}` | Switch a rule on or off or change its numbers. See below |
| `GET /honeypots`, `GET /honeypots/{id}` | Registered honeypots and their status. The list also has `removed`, the honeypots whose events are still stored |
| `GET /honeypot-templates` | The templates, `limit` and how many are `used` |
| `POST /honeypots` | Request a new honeypot (202) with `template` and `name` |
| `POST /honeypots/{id}/operations` | Request an `action` (202): `start`, `stop`, `restart` or `remove` |
| `GET /honeypot-operations` | The latest 20 of these requests with their state |
| `GET /retention`, `PUT /retention` | How long events are kept, how many each choice would delete, and the last deletion |
| `POST /honeypots/{id}/assessment-requests` | Request an assessment (202), with no body |
| `GET /honeypots/{id}/assessment-requests/latest` | `{ "request": … }`: the most recent request in any state, or `null` |
| `GET /assessment-requests/{id}` | Follow a request |
| `GET /honeypots/{id}/assessments` | History, newest first. Optional `limit`, `before`; the next page is `nextBefore` |
| `GET /honeypots/{id}/assessments/latest` | `{ "report": … }`, or `null` if never assessed |
| `GET /assessments/{id}` | A full report |
| `GET /report` | [Activity report](#report) for one period. Requires `from`; optional `to` |
| `GET /assessments/comparison?first=…&second=…` | Two completed assessments of one honeypot, check by check |

`includeTestActivity` applies to the overview, events, export, alerts, correlations and report.

`GET /health` and `GET /ready`, outside the base path, need no sign-in and return only a status.

### Rules to know

- **Time zone:** `timeZone` is an IANA name such as `Africa/Cairo`, default `UTC`. It decides where an hour or a day starts, also for zones with a half-hour offset. Results are still UTC times.
- **Failed logins:** Cowrie's `cowrie.login.failed`, and OpenCanary's FTP (`2000`) and HTTP (`3001`) login attempts, because OpenCanary never accepts one. The rules for failed logins count Cowrie logins only; OpenCanary has its own.
- **Events of an alert:** `matches` counts them. For the two rules that count failed logins, these are the logins that raised the alert and those after them, until none came for a full time window. It looks at most one day ahead and counts at most 5,000; `countIsMinimum` is then true. `offsetsMs` gives the first 200 times in milliseconds after the first login. If those logins were labelled as test activity after the alert was raised, only the evidence is known: `count` is then the threshold and `countIsMinimum` is true. For all other rules only the evidence is counted, and `countIsMinimum` is always true. This is calculated for display and does not change the alert.
- **Week:** `available` is false for a day on which nothing was delivered, so its zeros mean "not known". `previous` is `null` unless something was delivered on every day of both weeks. It covers the week before up to the same time of day.
- **Activity:** points are per hour if `from` is given and the period is 3 days or less (8 days for `GET /events/activity`), otherwise per day. In the overview, `instances` splits each point by honeypot. In the overview, a count of 0 means that a registered honeypot delivered something in that period, such as test activity, so collection was working at some time in it. A period without such a record is omitted: it may have been quiet or not collected. At most the latest 1,000 points are returned.
- **Event totals:** `total` counts all matching events, not only the page. Counting stops at 100,000; `totalIsMinimum` is then true.
- **Related events:** `relatedTo` is an event ID and `relation` is `source` (same source IP) or `session` (same session on the same honeypot). The server looks up the shared value, so it never appears in an address. Other filters still apply. The answer is 404 if the event does not exist or has no such value. A relation does not prove one attacker.
- **Breakdowns:** the 20 most frequent values of each kind, and the 5 most frequent source IPs.
- **Honeypot status:** taken from the availability checks of the latest completed assessment. `available` or `unavailable` applies as of `statusAsOf`, not now. It is `unknown` if the honeypot was never assessed (`never_assessed`), the assessment is more than 24 hours old (`outdated`), or those checks could not run (`not_assessed`). After a start or stop on the website, `statusReason` is `operation` and the status is `available` or `stopped`, until a newer assessment replaces it. Show `latestAssessment.overallResult` separately: an available honeypot can still have failed other checks.
- **Repeated requests:** a page that repeats a `GET` by itself must send `X-Background: 1`. The session is checked as usual, but its idle time is not extended.
- **Assessment requests:** a request stays `pending` until [`assess.py`](assurance.md#requested-assessments) runs on the Docker host. The API cannot start it.
- **Changes to honeypots:** a request is `pending`, then `running`, and ends as `succeeded`, `failed` with a `reason`, or `expired` after 10 minutes. The reasons are `start_failed`, `not_ready`, `stop_failed`, `events_waiting`, `interrupted` and `failed`. See [managing honeypots](honeypot-management.md).
- **Retention:** `keepDays` is 30, 90, 180, 365 or `null` for forever. Send the `revisionId` you loaded as `baseRevisionId`. See [automatic deletion](retention.md).
- **Detection rules:** send the `revisionId` you loaded as `baseRevisionId`. A change adds a revision and applies to later events; counting starts again. Earlier alerts keep their settings. Sending equal values changes nothing.
- **Correlation:** a shared source IP suggests a relation but does not prove one actor. At most 100 evidence events are returned per group, and `evidenceTruncated` shows when there are more.

### CSV export

`POST /events/export` takes the filters of `GET /events` in a JSON body, with lists instead of repeated parameters and without `limit` and `cursor`. This keeps captured values out of addresses, and the CSRF token is required. The list and the export share their filter code, so both select the same events.

```json
{ "from": "2026-01-14T00:00:00Z", "service": ["ssh"], "includeTestActivity": false, "order": "newest" }
```

| Topic | Behavior |
| --- | --- |
| Columns | `time_utc`, `instance_id`, `service`, `event_type`, `source_ip`, `source_port`, `session_id`, `username`, `password`, `command_or_path`, `test_activity` |
| File | UTF-8 with a byte order mark, named `hia-events-<UTC date and time>.csv` |
| Limit | 10,000 rows. If more match, nothing is exported. One export at a time |
| Reading | In batches of 50 events, waiting for a slow browser, so the file is never held in memory |
| Slow download | The connection is broken after 30 seconds without progress, or after 5 minutes in total, so other exports are not blocked. The browser then reports a failed download |
| Failure halfway | The connection is broken, so a cut file never looks complete. Only the error's type and code are logged |
| Log | User and number of rows, without filters or captured data |

Values match the stored data, with these exceptions:

1. Credentials are masked by the same rules as on the pages.
2. A value that starts with `=`, `+`, `-`, `@`, a tab or a line break, also after spaces, gets an apostrophe in front, so that a spreadsheet does not run it as a formula. The same applies after a semicolon, tab or line break inside a value, because Excel splits cells at semicolons in many regions.
3. Hidden characters are written out, such as `\u{202e}`.

The original record is never included.

### Report

`GET /report` reads everything in one database snapshot, so the totals agree with each other. The period is at most 366 days. The response contains:

- `totals`, `eventTypes`, and `services` by honeypot. The two lists hold at most 50 entries; `eventTypesTruncated` and `servicesTruncated` show when there are more;
- the latest 100 `alerts`, with the settings used for each, and the current `rule`. `totals.alerts` counts all of them;
- for each honeypot, the latest assessment that was completed in the period, with all counts and every check that did not pass. `assessment` is `null` if there was none.

It contains no passwords, commands, session IDs or original records.

## Example responses

All values are invented.

`POST /auth/sign-in`

```json
{
  "user": { "username": "example-admin", "role": "administrator" },
  "csrfToken": "EXAMPLE-CSRF-TOKEN",
  "expiresAt": "2026-01-15T21:00:00.000Z",
  "idleExpiresAt": "2026-01-15T09:30:00.000Z"
}
```

`GET /overview?from=2026-01-14T00:00:00Z`

```json
{
  "from": "2026-01-14T00:00:00Z", "to": null, "includesTestActivity": false,
  "totals": { "events": 42, "uniqueSourceIps": 3, "failedLogins": 42, "honeypots": 2, "alerts": 1 },
  "activity": { "bucket": "hour", "points": [{ "start": "2026-01-14T08:00:00Z", "count": 42, "instances": { "cowrie-lab": 30, "opencanary-lab": 12 } }] },
  "breakdown": {
    "instances": [{ "value": "cowrie-lab", "count": 30 }, { "value": "opencanary-lab", "count": 12 }],
    "categories": [{ "value": "authentication", "count": 42 }],
    "services": [{ "value": "ssh", "count": 30 }, { "value": "http", "count": 12 }],
    "eventTypes": [{ "value": "cowrie.login.failed", "count": 30 }, { "value": "3001", "count": 12 }],
    "sources": [{ "value": "192.0.2.10", "count": 40 }, { "value": "192.0.2.11", "count": 1 }, { "value": "192.0.2.12", "count": 1 }]
  },
  "recentAlerts": [],
  "honeypots": [{
    "instanceId": "cowrie-lab", "name": "Cowrie laboratory", "honeypotType": "cowrie",
    "status": "available", "statusReason": "assessed", "statusAsOf": "2026-01-14T09:00:30.000Z",
    "latestAssessment": {
      "assessmentId": "00000000-0000-4000-8000-0000000000a1", "startedAt": "2026-01-14T09:00:00.000Z", "completedAt": "2026-01-14T09:00:30.000Z",
      "state": "completed", "overallResult": "Passed", "counts": { "Passed": 15, "Failed": 0, "Warning": 0, "Not Assessed": 0 }
    }
  }]
}
```

`recentAlerts` holds items like those of `GET /alerts`.

`GET /overview/week?timeZone=Africa/Cairo`, shortened to one hour, day and honeypot

```json
{
  "from": "2026-01-07T22:00:00Z", "timeZone": "Africa/Cairo", "includesTestActivity": false,
  "hours": [{ "start": "2026-01-14T08:00:00Z", "count": 42 }],
  "days": [{ "start": "2026-01-13T22:00:00Z", "available": true, "events": 42, "uniqueSourceIps": 3, "failedLogins": 42, "alerts": 1 }],
  "totals": { "events": 42, "uniqueSourceIps": 3, "failedLogins": 42, "alerts": 1 }, "previous": null,
  "instances": [{
    "instanceId": "cowrie-lab", "events": 30, "uniqueSourceIps": 2, "alerts": 1,
    "days": [{ "start": "2026-01-13T22:00:00Z", "count": 30, "available": true }], "services": [{ "value": "ssh", "count": 30 }]
  }]
}
```

`GET /events/activity?service=ssh`. `of` counts the events of the same period without the other filters.

```json
{ "from": null, "to": null, "bucket": "day", "points": [{ "start": "2026-01-14T00:00:00Z", "count": 30 }], "of": 42, "ofIsMinimum": false, "includesTestActivity": false }
```

`GET /events?service=ssh&limit=1`

```json
{
  "items": [{
    "eventId": "00000000-0000-4000-8000-000000000001", "time": "2026-01-14T08:15:00.123000Z", "receivedAt": "2026-01-14T08:15:01.000Z",
    "instanceId": "cowrie-lab", "honeypotType": "cowrie", "eventType": "cowrie.login.failed", "category": "authentication", "service": "ssh",
    "sourceIp": "192.0.2.10", "sourcePort": 40000, "destinationPort": 2222, "sessionId": "example-session",
    "message": "login attempt [[masked]] failed", "testActivity": false
  }],
  "nextCursor": "EXAMPLE-CURSOR", "total": 30, "totalIsMinimum": false, "includesTestActivity": false
}
```

`time` is when the honeypot says the event happened, or the receipt time if it gave none. List messages are cut to 300 characters. `GET /events/{id}` returns the same fields with the full message, plus:

```json
{
  "occurredAt": "2026-01-14T08:15:00.123Z", "originalTimestamp": "2026-01-14T08:15:00.123000Z", "destinationIp": "192.0.2.20",
  "attributes": { "eventid": "cowrie.login.failed", "username": "example", "password": "[masked]" },
  "alerts": []
}
```

`GET /events/{id}/raw`

```json
{
  "eventId": "00000000-0000-4000-8000-000000000001", "receivedAt": "2026-01-14T08:15:01.000Z", "instanceId": "cowrie-lab", "honeypotType": "cowrie",
  "rawEvent": "{\"eventid\":\"example\"}", "warning": "Unmasked captured data. It can contain credentials and hostile text."
}
```

`GET /alerts/{id}`. `GET /alerts` returns `items` and `total`, without `evidence`, `rule.explanation` and `rule.meaning`.

```json
{
  "alertId": "00000000-0000-4000-8000-0000000000b1", "severity": "medium",
  "detectedAt": "2026-01-14T08:15:05.000000Z", "observedFrom": "2026-01-14T08:15:00.000000Z", "observedTo": "2026-01-14T08:15:04.000000Z",
  "instanceId": "cowrie-lab", "honeypotType": "cowrie", "sourceIp": "192.0.2.10", "includesTestActivity": false,
  "description": "5 failed authentication events were observed from one source IP on one honeypot within 60 seconds; this pattern may warrant investigation.",
  "rule": {
    "key": "repeated_failed_authentication", "title": "Repeated failed authentication", "category": "Password attacks", "kind": "count", "unit": "failed login", "units": "failed logins",
    "explanation": "Counts failed Cowrie logins …", "meaning": "Many failed logins in a short time …",
    "revisionId": "00000000-0000-4000-8000-000000000001", "threshold": 5, "windowSeconds": 60
  },
  "matches": { "count": 6, "countIsMinimum": false, "lastAt": "2026-01-14T08:15:20.000000Z", "offsetsMs": [0, 1000, 2000, 3000, 4000, 20000] },
  "evidence": []
}
```

`evidence` holds the events that raised the alert, like those of `GET /events` with `username` and the masked `password`, in time order.

`GET /alerts/{id}/correlations`

```json
{
  "from": "2026-01-14T07:15:00.000Z", "to": "2026-01-14T09:15:04.000Z", "windowSeconds": 3600, "includesTestActivity": false, "total": 1, "nextOffset": null,
  "items": [{
    "sourceIp": "192.0.2.10", "from": "2026-01-14T08:15:00.000000Z", "to": "2026-01-14T08:20:00.000000Z", "eventCount": 6,
    "instances": [{ "instanceId": "cowrie-lab", "honeypotType": "cowrie" }, { "instanceId": "opencanary-lab", "honeypotType": "opencanary" }],
    "categories": ["authentication"], "protocols": ["http", "ssh"],
    "summary": "6 potentially related events from one source IP were observed across 2 honeypot instances.",
    "evidence": [{ "publicationId": "00000000-0000-4000-8000-000000000001", "time": "2026-01-14T08:15:00.000000Z", "instanceId": "cowrie-lab", "honeypotType": "cowrie", "category": "authentication", "protocol": "ssh" }],
    "evidenceTruncated": false
  }]
}
```

`publicationId` is the event ID.

`PUT /detection-rules/repeated_failed_authentication` with `{ "baseRevisionId": "…", "enabled": true, "threshold": 6, "windowSeconds": 60 }`. All four are required. `limits` gives the allowed numbers of the rule; where both are 1, the threshold is fixed. An unknown rule returns 404. `GET /detection-rules` returns `items` of the same form, with `alerts` in addition: how many the rule raised so far, without test activity.

```json
{
  "key": "repeated_failed_authentication", "title": "Repeated failed authentication", "category": "Password attacks", "severity": "medium",
  "kind": "count", "unit": "failed login", "units": "failed logins", "acrossHoneypots": false,
  "explanation": "Counts failed Cowrie logins …", "meaning": "Many failed logins in a short time …",
  "limits": { "threshold": [2, 100], "windowSeconds": [1, 86400] }, "defaults": { "enabled": true, "threshold": 5, "windowSeconds": 60 },
  "revisionId": "00000000-0000-4000-8000-0000000000c2", "enabled": true, "threshold": 6, "windowSeconds": 60, "createdAt": "2026-01-14T10:00:00.000Z"
}
```

`POST /honeypots/{id}/assessment-requests` and `GET /assessment-requests/{id}`. Once claimed, `state` is `running`, `completed` or `interrupted`. An unclaimed request becomes `expired`.

```json
{
  "requestId": "00000000-0000-4000-8000-0000000000d1", "instanceId": "cowrie-lab", "requestedAt": "2026-01-14T10:00:00.000Z", "expiresAt": "2026-01-15T10:00:00.000Z",
  "state": "pending", "assessmentId": null, "startedAt": null, "completedAt": null, "overallResult": null
}
```

`GET /honeypots` returns `items` with the overview's honeypot fields plus `managementMode`, `sourceId`, `connection`, `expectedServices`, `template` (`null` for the laboratory honeypots) and `operation`, the latest requested change or `null`. History returns `items` like `latestAssessment`, each with `instanceId` and `results`, the status of every check by its ID.

`GET /assessments/{id}`. The [assurance guide](assurance.md#backend-operations) explains reports and comparisons.

```json
{
  "assessmentId": "00000000-0000-4000-8000-0000000000a1", "instanceId": "cowrie-lab", "startedAt": "2026-01-14T09:00:00.000Z", "completedAt": "2026-01-14T09:00:30.000Z",
  "state": "completed", "overallResult": "Warning", "counts": { "Passed": 0, "Failed": 0, "Warning": 1, "Not Assessed": 0 },
  "instance": { "instanceId": "cowrie-lab", "name": "Cowrie laboratory", "honeypotType": "cowrie" }, "notAssessed": [],
  "notes": ["These checks cover only what they describe. …"],
  "checks": [{
    "checkId": "configuration.resource-limits", "category": "configuration", "status": "Warning", "title": "Resource limits", "explanation": "Are memory, CPU and process limits set?",
    "startedAt": "2026-01-14T09:00:10.000Z", "endedAt": "2026-01-14T09:00:10.100Z", "findings": ["Warning: no CPU limit"],
    "evidence": { "cpus": 0, "findings": ["Warning: no CPU limit"] }, "recommendation": "Set memory, CPU and process limits."
  }]
}
```

`GET /assessments/comparison`. `earlier` and `later` in each check are full checks as above, or `null`.

```json
{
  "instanceId": "cowrie-lab",
  "earlier": { "assessmentId": "00000000-0000-4000-8000-0000000000a0", "overallResult": "Passed" },
  "later": { "assessmentId": "00000000-0000-4000-8000-0000000000a1", "overallResult": "Warning" },
  "checks": [{ "checkId": "configuration.resource-limits", "title": "Resource limits", "change": "worsened", "findingsChanged": true, "earlier": null, "later": null }]
}
```

The two summaries also contain the other fields of `latestAssessment`.

## Validation

These are the Stage 10.1 results. For later stages, see the [web interface](frontend.md#validation).

On 22 December 2026, all 355 backend tests, typecheck, build and Compose validation passed sequentially. In the isolated Compose project:

| Check | Result |
| --- | --- |
| Migration 9 to 10, applied twice | Existing rows and application role permissions identical |
| `web/verify.ts`: every operation over HTTP with the `hia_web` role | Passed, including masking, paging in both directions, sign-out, idle and absolute expiry, and denied database operations |
| `web-user` in a terminal | Password never shown; mismatched, short, duplicate and piped input refused |
| Load: 20 parallel requests, 4,900 events, records up to 250 KB | No errors. Peak 89 MiB of the 128 MiB limit; slowest response 6.2 s |
| Existing intelligence, assurance and worker verifiers | Passed |

To repeat the API check, use a new, empty isolated database after building the image and `backend/dist`:

```powershell
docker compose -f infrastructure/phase75/compose.yaml up -d --wait postgres
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps migrate
docker compose -f infrastructure/phase75/compose.yaml run --rm --no-deps --user 0:0 --entrypoint sh verify -c "mkdir -p /run/postgres; printf phase75-synthetic-admin >/run/postgres/password; printf phase75-synthetic-app >/run/postgres/app-password; printf phase75-synthetic-web >/run/postgres/web-password; exec node /app/dist/modules/web/verify.js"
docker compose -f infrastructure/phase75/compose.yaml down
```

In the laboratory, migration 10 left existing rows identical and only the web API container was added. It answered on `127.0.0.1:3100`, was refused on the computer's other addresses, and could not be reached from the honeypot or collector networks. Protected endpoints returned 401, and the sixth failed sign-in returned 429. Through the restricted role, the API's queries listed 57 operational and 89 total events, matching the statistics. None of the 24 events with a captured password showed it in the masked view. No user was created, so signed-in requests were tested only in isolation.

Both honeypots then passed a full assessment, which shows that event collection still works. Operational statistics stayed at 57 events, with no alerts.

The first live container was stopped for exceeding its memory limit. A diagnostic was running a second Node.js process inside it, and the health check also started one every 30 seconds. The health check now uses the shell instead.

## Limitations

- The connection is plain HTTP on this computer. Current Chrome, Edge and Firefox accept `Secure` cookies there; Safari does not. Serving other computers would need HTTPS.
- Browsers do not separate cookies by port, so another program serving pages on `127.0.0.1` could receive the session cookie if its path starts with `/api`.
- Docker needs a network with outside access to publish a port, so this container can open outbound connections. No name resolution for outside hosts is configured.
- The sign-in limit is kept in memory. A restart clears it, and anyone using this computer can block new sign-ins for up to 15 minutes. Existing sessions continue.
- Settings changes and requests are attributed to a user only in the container log, which is rotated.
- Event queries scan the matching events, which is fine for laboratory volumes but would need indexes for much larger ones.
- There is no multi-factor authentication, user list, user removal or password change in the interface.
