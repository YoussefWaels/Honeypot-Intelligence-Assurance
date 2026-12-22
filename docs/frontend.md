# Web interface (Stages 10.2 to 10.4)

The administrator interface for attack intelligence and honeypot assurance. It is a React application in `frontend/`, served by the [web API](web-api.md) at the same address. It needs no container of its own and no CORS.

## Open it

With the web API running and a [user created](web-api.md#create-the-first-user), open <http://127.0.0.1:3100> in Chrome, Edge or Firefox on this computer and sign in.

After changing the frontend or the web API:

```powershell
docker compose -f infrastructure/compose.yaml --profile web build web-api
docker compose -f infrastructure/compose.yaml --profile web up -d --no-deps --wait web-api
```

## Pages

| Page | Content |
| --- | --- |
| Overview | Key numbers, event activity, instances with their latest assessment, recent alerts and breakdowns |
| Honeypots | List, and details with the latest assessment's checks, findings and evidence. View only |
| Events | Explorer with all filters, list and timeline, event details and raw event |
| Alerts | List with filters, one page per alert, and detection settings |
| Assurance | Latest result of each honeypot, starting an assessment, history, full reports and comparison |

Test activity is left out unless you include it. A notice is then shown, and test events are labelled **Test**. Missing values are shown as "Not available". Times are shown in local time; the switch in the top bar changes to UTC. Daily chart bars are always UTC days.

### Overview

Choose the last 24 hours, the last 7 days or all time. "Last 24 hours" is the current hour and the 23 before it; "Last 7 days" is today and the 6 days before it, in UTC. The exact start is shown under each number.

Cards, instances, alerts and breakdown rows open the matching page with the same period and test setting. Each breakdown shows the 6 most frequent values and puts the rest in one row, so it adds up to the total.

In the activity chart, an empty period is zero only if a registered honeypot delivered something in it. Striped periods have no such record: it is not known whether they were quiet or not collected. This does not check each honeypot separately, or the whole length of a period.

### Event explorer

- **Filters:** period or custom range, honeypot, event type, service, source IP and test activity. All of them apply together. **Clear all** returns to the last 7 days without filters. Custom ranges use the time zone chosen in the top bar; the end is not included.
- **Views:** a list or a timeline grouped by day, newest or oldest first, 25 events per page, with the total.
- **Reload and Back** keep the filters and the page.
- **Details:** normalized fields, source and receipt time, session, related alerts, and links to events with the same source IP or session. These are related activity, not proof of the same attacker.
- **Original raw event:** loaded only after **Show raw event**, because it can contain captured credentials. Each view is logged. It is forgotten when hidden or closed.

### Alerts

- **List:** period or custom range, severity, honeypot, source IP and test activity, 25 per page, with the total. Without alerts, the page says what would raise one under the current settings. The filters behave like those of the event explorer.
- **Alert page:** **What was observed** holds only facts from the events. **What this may mean** holds only interpretation. Below them are the rule with the settings used at that time, the evidence as a timeline in order, and related activity on other honeypots from an hour before to an hour after. Each event opens its details. Related activity is not proof of the same attacker.

The interface offers no blocking, response or remediation.

### Detection settings

Open **Detection settings** from the Alerts page. It shows the current rule and its latest 50 revisions. You can change the threshold (2 to 100 failed logins) and the window (1 to 86,400 seconds). **Review changes** checks the values and shows what will change; nothing is saved before **Save settings**.

Changes affect new analysis only. Existing alerts keep their settings, and past events are not checked again. If someone else changed the settings after you reviewed them, your change is refused and your values are kept for another review.

### Assurance

Each honeypot shows its latest completed assessment: the number of checks with each of the four statuses, checks grouped by area, findings, evidence and recommendations. Areas where everything passed start closed. Checks that were not assessed are named above the list, whatever the overall result.

**Start assessment** only records a request. The website cannot run an assessment: the [assessment runner](assurance.md#start-the-assessment-runner) must be active on the Docker host.

```powershell
python infrastructure/assurance/assess.py --watch
```

| State | Meaning |
| --- | --- |
| Waiting for the assessment runner | Nothing has started. The page shows the command above |
| Assessment running | A runner took the request |
| Requested assessment completed | The report below is its result |
| Assessment interrupted | It started but did not finish, so there is no result. Start a new one |
| Request expired | No runner took it within 24 hours |

While a request is waiting or running, the page asks for its state every 5 seconds. It does so only while the page is open and visible, stops after 15 minutes, and then offers **Check again**.

**History** lists all assessments of one honeypot. Select two completed ones to compare them side by side, or use **Compare with previous**. The comparison first shows only checks whose status or findings changed.

### What the statuses mean

Each status has a text label and its own icon or dot shape, so it does not depend on color. Green is used only for **Healthy** and **Passed**.

| Honeypot status | Meaning |
| --- | --- |
| Healthy | Assessed in the last 24 hours, available, and every check passed |
| Warnings / Checks failed | Available, but the latest assessment had warnings or failures |
| Unavailable | The honeypot or an expected service was not available |
| Partly assessed | Available, but some checks could not be completed |
| Outdated, Unknown, Not assessed | The current status is not known. Shown in grey with a dashed or hollow marker |

The number of healthy honeypots is green only when all of them are healthy.

## Security

- **Pages:** `default-src 'none'`, with scripts, styles, images and requests allowed only from the same server. There are no inline scripts or styles, and no fonts or files from the internet. The files are read into memory at start, so a request cannot reach other files.
- **Before sign-in:** the application files can be read without a session. They contain no data. Every page then shows only the sign-in form until the API confirms a session.
- **Session:** the session token stays in the `HttpOnly` cookie. The CSRF token is kept in memory and is fetched again after a reload. Nothing is written to browser storage.
- **Expiry:** when the API refuses the session, or the idle or absolute limit passes, all loaded data is removed and the sign-in page explains why. The only timed requests follow a waiting or running assessment. They are marked so that the API does not extend the session, and an unattended page still signs out. Use **Refresh** for other new data.
- **Addresses:** the browser address holds only the period, honeypot, severity, order, view, test setting and event, alert or assessment IDs. Source IPs, event types and services stay in the browser's history entry, which survives a reload and Back but does not follow a link into a new tab. The page then says which filters are missing. Browsers may save history entries on disk to restore tabs. Session IDs and user names are in neither: related activity is requested by event ID.
- **Captured data:** `Captured` in `src/components/captured.tsx` shows it as plain text, never as HTML or a link. Invisible, control and text-direction characters are written out, such as `\u{202e}`. Use it for every value from a honeypot.

## Development

```powershell
cd frontend
npm ci
npm run typecheck
npm test
npm run build
```

`npm run dev` serves the pages on `http://127.0.0.1:5173` and forwards `/api` to the web API. Signing in there also needs `http://127.0.0.1:5173` in the web API's `WEB_ORIGINS`. Prefer the browser test below, which uses synthetic data.

| Path | Content |
| --- | --- |
| `src/api/` | Response types, the API client and its queries |
| `src/session/` | Sign-in state and expiry |
| `src/lib/search.ts` | Event and alert filters in the address and history entry |
| `src/components/ui/` | Basic shadcn/ui-style components. Panels use the browser's own dialog, because the usual library adds inline styles that the page policy blocks |
| `src/components/` | Table and pages, event details and timeline, assessment report and request, status, number card, filters, time, chart, and loading, empty and error states |
| `src/pages/` | One file per page |
| `tests/`, `e2e/` | Component tests and browser tests |

### Browser test

This starts an in-memory database with synthetic data, creates a temporary user with a random password, runs the web image with its live limits, tests it with Microsoft Edge, and removes everything. It never contacts the live services.

```powershell
docker compose -f infrastructure/compose.yaml --profile web build web-api
python infrastructure/phase75/verify_web.py
```

Add `--performance` to add 10,000 synthetic events and measure the API instead.

Screenshots are written to `frontend/test-results/screenshots`. Set `HIA_TEST_BROWSER=chrome` to use Chrome.

## Validation

On 22 December 2026, for Stage 10.4, these passed: 376 backend tests, 62 component tests, both typechecks and builds, Compose validation, the browser and speed tests below, and the API verifier on isolated PostgreSQL. `npm audit` reported no known vulnerabilities.

In the sequential run, one older browser test failed because it clicked before its filter had loaded. The test was corrected, and all 15 browser tests then passed in a full repeat.

The browser tests cover sign-in, every page at 1366×768 and 390×844, each filter and all together, reload and Back, paging, the timeline, a browser in the Cairo time zone against UTC, test activity, the raw event, hostile content, empty and error states, session end and sign-out. The workflow tests raise an alert with failed logins and follow it to its evidence, change the settings despite a conflicting edit and show that detection uses them, take an assessment from request to report, interrupt one and expire one, and compare assessments. `e2e/lab.mjs` stands in for the honeypots, worker and runner there. Totals and breakdowns are compared with counts made directly in the isolated database. Each test also fails on a policy violation, a script error, a request to another host, or anything in browser storage. An automated accessibility check (axe, WCAG 2.1 A and AA) found no violations.

### Speed

SRS target: 95% of requests within 3 seconds. Measured on the development laptop with 10,051 events, the live limits (0.5 CPU, 128 MiB) and 20 requests of each kind:

| Request | Median | 95% |
| --- | --- | --- |
| Overview, all time | 315 ms | 473 ms |
| Overview, 7 days | 171 ms | 253 ms |
| Events, any page or order | 213 to 220 ms | 385 ms |
| Search by source IP, or by all filters | 19 to 23 ms | 86 ms |
| Related activity, event details, filter values | 8 to 26 ms | 69 ms |
| Mixed, 4 at the same time | 375 ms | 1.5 s |

All 272 requests took less than 3 seconds, so no index was added. These are API times, without drawing the page.

### Laboratory

Only the web API container was replaced. The sign-in page loaded in a real browser, and `/api` returned 401 without a session. An assessment of each honeypot was then requested with the assurance command and carried out by `assess.py --watch`. Both passed, which shows that event collection still works. This added 8 labelled test events; the 57 operational events, 0 alerts and the detection settings did not change. Signed-in pages were tested only in isolation.

The browser tests found that the web API kept about 20 MiB after each of the first sign-ins and could reach its memory limit. This was already so in Stage 10.1 and is [fixed](web-api.md#security-design); the peak in these tests is now 61 MiB.

## Limitations

- On a phone, wide tables scroll sideways inside their card. The timeline does not need this.
- Only `medium` severity exists, so the severity filter has one value.
- Turning detection on or off is possible only through the API. The page shows the state.
- The revision history does not show who made a change. The container log does.
- The page cannot tell whether a runner is active. It knows only that no runner has taken the request yet.
- An assessment started directly with `assess.py` is shown as running only in the history.
- The page and the two selected assessments of the history are reset by a reload.
- Breakdown rows for missing values cannot be opened, because there is no filter for a missing value.
- The filter lists hold at most 100 values each.
- Nothing refreshes automatically except the state of a requested assessment.
- The automated accessibility check does not replace a test with a screen reader.
- The browser tests ran in Edge only.
