# Web interface (Phase 10)

The administrator interface for attack intelligence and honeypot assurance. It is a React application in `frontend/`, served by the [web API](web-api.md) at the same address. It needs no container of its own and no CORS.

## Open it

With the [laboratory started](setup.md#start) and a [user created](web-api.md#create-the-first-user), open <http://127.0.0.1:3100> in Chrome, Edge or Firefox on this computer and sign in.

After changing the frontend or the web API:

```powershell
docker compose -f infrastructure/compose.yaml --profile web build web-api
docker compose -f infrastructure/compose.yaml --profile web up -d --no-deps --wait web-api
```

## Pages

| Page | Content |
| --- | --- |
| Overview | When attackers came, what needs a look, weekly numbers, events by honeypot, latest assessments and breakdowns |
| Events | Explorer with all filters, list and timeline, event details, raw event and CSV export |
| Alerts | List with filters, one page per alert, and the detection rules |
| Honeypots | Activity, services and latest assessment of each honeypot, and a details page. Start, stop, restart, create and remove honeypots |
| Assurance | Latest result of each honeypot, requesting an assessment, history, full reports and comparison |
| Report | Summary of one period to print or save as PDF |
| Settings | How long events are kept |

Test activity is left out unless you include it. A notice is then shown, and test events are labelled **Test**. Missing values are shown as "Not available". Times are shown in local time; the switch in the top bar changes to UTC. Hours and days follow the same choice.

### Overview

Choose the last 24 hours, the last 7 days or all time. "Last 24 hours" is the current hour and the 23 before it; "Last 7 days" is today and the 6 days before it. The period applies to everything except **When attackers came**, which always shows 7 days.

- **Title:** states the result. It says that everything passed only if every honeypot has a finished assessment without a failed, warning or not assessed check.
- **When attackers came:** one row per day and one cell per hour. An empty cell means "None recorded", not that the honeypot was listening. Point at a cell or use the arrow keys to see its number. Screen readers get the same data as a table.
- **Worth a look:** up to three rows, checks that need attention first, then the newest alerts. An assessment older than 24 hours is listed as not current.
- **Can you trust the honeypots?:** the latest assessment of each honeypot. A passed one older than 24 hours is shown as **Outdated**, with its time.
- **Numbers:** compared with the week before only if something was delivered on every day of both weeks.
- **Events by honeypot:** a period is zero only if a registered honeypot delivered something in it. Striped periods have no such record: it is not known whether they were quiet or not collected. **Show as table** gives the same numbers.
- **Breakdowns:** the most frequent values. The rest is in one row, so the list adds up to the total.

A failed login is Cowrie's failed login event, or any FTP or HTTP login attempt on OpenCanary, because OpenCanary never accepts one. The rule for repeated failed logins counts only Cowrie logins.

### Event explorer

- **Filters:** period or custom range, honeypot, event type, service, source IP and test activity. All of them apply together. **Clear filters** returns to the last 7 days without filters. Custom ranges use the time zone chosen in the top bar; the end is not included.
- **Strip:** the number of matching events over the period, and the total without the other filters.
- **Views:** a list or a timeline grouped by day, newest or oldest first, 25 events per page, with the total.
- **Reload and Back** keep the filters and the page.
- **Details:** normalized fields, source and receipt time, session, related alerts, and links to events with the same source IP or session. These are related activity, not proof of the same attacker.
- **Original raw event:** loaded only after **Show raw event**, because it can contain captured credentials. Each view is logged. It is forgotten when hidden or closed.
- **Export CSV:** downloads every event that matches the filters, not only the visible page, in the same order. The panel shows the number of events and the columns first. At most 10,000 events; narrow the filters if more match. Passwords are masked, and text that a spreadsheet could run as a formula gets an apostrophe in front. See the [format](web-api.md#csv-export).

### Source IP summary

What one address did, whether or not it raised an alert: first and last time seen, honeypots, services, kinds of events, failed logins, activity over time and alerts. Open it with **Summary of this source IP** in an event's details, on an alert, or in the event explorer when it is filtered by source IP. Another address, a period and test activity can be chosen on the page. It only describes recorded events; one address is not proof of one attacker. Like other captured values, the address is kept out of the page's address.

### Alerts

- **List:** period or custom range, severity, rule, honeypot, source IP and test activity, 25 per page, with the total. Each tick mark is one event of the alert; marks packed together came within a short time. Without alerts, the page says how many rules are switched on. The filters behave like those of the event explorer.
- **Alert page:** **What was observed** holds only facts from the events. **What this may mean** holds only interpretation. Below them are the rule with the settings used at that time, the evidence in order with the user names tried or the commands sent, everything else from the same source IP, and related activity on other honeypots from an hour before to an hour after. Each event opens its details. Related activity is not proof of the same attacker.

The interface offers no blocking, response or remediation.

### Detection rules

Open **Detection rules** from the Alerts page. It lists the [30 rules](intelligence.md#the-rules) by category, with their severity and number of alerts. The switch turns a rule on or off at once.

Open a rule to see what it looks for, what a match may mean and its latest 50 revisions. You can change its number and its time window (1 to 86,400 seconds). Some rules always need only one event, so only the time can be changed. **Save rule** checks the values and shows what will change; nothing is saved before **Change rule**.

Changes affect new analysis only. Existing alerts keep their settings, and past events are not checked again. If someone else changed the settings after you reviewed them, your change is refused and your values are kept for another review.

### Honeypots

Each honeypot can be started, stopped, restarted and removed, and **New honeypot** creates one from a template. Stopping and removing ask first. The page only records a request, so the runner must be active; while a request waits, the page shows the command that starts it. The page then follows the request by itself, every 3 seconds while it is open and visible, and says how it ended. [Managing honeypots](honeypot-management.md) explains the actions, templates and limits.

Removed honeypots are listed below the others with a link to their events.

### Settings

Shows how many events each choice would delete. Nothing is deleted before **Delete old events**. See [automatic deletion](retention.md).

### Assurance

Each honeypot shows its latest completed assessment: one cell per check, and the number of checks with each of the four statuses. **All checks** lists them by area for all honeypots side by side; open a row for its findings, evidence and recommendation. Checks that were not assessed are named, whatever the overall result.

**Request assessment** only records a request. The website cannot run an assessment: the [assessment runner](assurance.md#start-the-assessment-runner) must be active on the Docker host.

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

**History** lists all assessments of one honeypot with the result of every check. Select two completed ones to compare them side by side, or use **Compare with previous**. The comparison first shows only checks whose status or findings changed.

### Report

Choose the last 24 hours, the last 7 days or a custom range of up to 366 days, then **Print or save as PDF**. The report holds the totals, up to 100 alerts with the rule settings used, and the latest assessment of each honeypot that was completed in the period. Without one it says "No assessment in this period". It contains no passwords, commands or session IDs. All numbers come from one point in time, and nothing can be printed unless the whole report has loaded.

### What the statuses mean

Each status has a text label and its own icon, so it does not depend on color. Green, orange and red are used only for status.

| Honeypot status | Meaning |
| --- | --- |
| Healthy | Assessed in the last 24 hours, available, and every check passed |
| Warnings / Checks failed | Available, but the latest assessment had warnings or failures |
| Unavailable | The honeypot or an expected service was not available |
| Stopped | Stopped on the website. It records nothing until it is started again |
| Not assessed since it started | It answered when it was started, but its checks have not run since |
| Partly assessed | Available, but some checks could not be completed |
| Outdated, Unknown, Not assessed | The current status is not known. Shown in grey with a dashed outline |

## Security

- **Pages:** `default-src 'none'`, with scripts, styles, images, fonts and requests allowed only from the same server. There are no inline scripts or styles, and nothing loads from the internet. The three fonts are part of the build. The files are read into memory at start, so a request cannot reach other files.
- **Before sign-in:** the application files can be read without a session. They contain no data. Every page then shows only the sign-in form until the API confirms a session.
- **Session:** the session token stays in the `HttpOnly` cookie. The CSRF token is kept in memory and is fetched again after a reload. Nothing is written to browser storage.
- **Expiry:** when the API refuses the session, or the idle or absolute limit passes, all loaded data is removed and the sign-in page explains why. The only timed requests follow a waiting or running assessment or change to a honeypot. They are marked so that the API does not extend the session, and an unattended page still signs out. Use **Refresh** for other new data.
- **Addresses:** the browser address holds only the period, honeypot, severity, rule, order, view, test setting and event, alert or assessment IDs. Source IPs, event types and services stay in the browser's history entry, which survives a reload and Back but does not follow a link into a new tab. The page then says which filters are missing. Browsers may save history entries on disk to restore tabs. Session IDs and user names are in neither: related activity is requested by event ID.
- **Captured data:** `Captured` in `src/components/captured.tsx` shows it as plain text, never as HTML or a link. Invisible, control and text-direction characters are written out, such as `\u{202e}`. Use it for every value from a honeypot.

## Design

The design is a honeycomb: an empty cell is quiet, and a cell fills with honey when a honeypot catches something. The same shape shows the assurance checks. Colors, fonts and sizes are tokens at the top of `src/index.css`. Rules to keep:

- Hexagons are only for the hours, the checks, the logo, the sign-in page and empty panels.
- Honey is for activity, blue for Cowrie, pink for OpenCanary. Green, orange and red are only for status, always with an icon and a word.
- Captured values use the monospaced font.
- On a phone, the page never scrolls sideways. Only the hours and wide tables scroll in their own box.
- Nothing moves when a page loads.

### Differences from the approved mockup

| Difference | Reason |
| --- | --- |
| Real names, such as "Cowrie laboratory", "Repeated failed authentication" and the 15 check titles | The mockup used sample names |
| **Detection rules** lists 30 rules with switches, and alerts have a filter for the rule | Added later, on 23 December 2026 |
| The period and test switches are above the honeycomb, with **All time** | They control the whole page |
| **Show as table**, **By service**, **All others**, **All events**, newest or oldest first, and pages instead of "Show more" | Kept from the earlier version |
| **Apply** for the source IP; **Clear filters** only when a filter is set | An address is searched only when complete |
| **Request assessment** on each honeypot, and a honeypot filter | A request is for one honeypot |
| Links to the full assessment, the history and the comparison. History and comparison have their own title | Kept from the earlier version |
| Masked passwords are shown as `[masked]`, not as dots | The same text as everywhere else |
| Alert evidence is the events that raised the alert. The total is shown beside it | These are the stored evidence |
| The notes compare with the week before, but do not say how many addresses are new | Not calculated |
| An alert for failed logins does not say whether one was accepted later | Another rule raises an alert for that |
| Without events, the panel says what will appear there instead of drawing an empty chart | Written instruction |
| Exact times with seconds on alerts and in the report, custom range in the report | Needed for evidence |
| The CSV file also has `session_id`, and uses the stored field names | Written instruction |
| Icons from `lucide-react`, so Honeypots has a server instead of a jar. User name above **Sign out** | Written instruction; kept from the earlier version |

## Development

```powershell
cd frontend
npm ci
npm run typecheck
npm test
npm run build
npm run format
```

`npm run dev` serves the pages on `http://127.0.0.1:5173` and forwards `/api` to the web API. Signing in there also needs `http://127.0.0.1:5173` in the web API's `WEB_ORIGINS`. Prefer the browser test below, which uses synthetic data.

| Path | Content |
| --- | --- |
| `src/api/` | Response types, the API client and its queries |
| `src/session/` | Sign-in state and expiry |
| `src/lib/search.ts` | Event and alert filters in the address and history entry |
| `src/components/ui/` | Basic shadcn/ui-style components. Panels use the browser's own dialog, because the usual library adds inline styles that the page policy blocks |
| `src/components/` | Honeycombs (`hour-comb.tsx`, `check-comb.tsx`), table and pages, event details and timeline, export, assessment report and request, status, filters, time, chart, and loading, empty and error states |
| `src/pages/` | One file per page |
| `tests/`, `e2e/` | Component tests and browser tests |

### Browser test

This starts an in-memory database with synthetic data, creates a temporary user with a random password, runs the web image with its live limits, tests it with Microsoft Edge, and removes everything. It never contacts the live services.

```powershell
docker compose -f infrastructure/compose.yaml --profile web build web-api
python infrastructure/phase75/verify_web.py
```

| Option | Instead of the tests |
| --- | --- |
| `--look=busy`, `--look=little` or `--look=none` | Photographs every page at both sizes with that much data, with the same page and accessibility checks |
| `--performance` | Adds 10,000 synthetic events and measures the API |

Screenshots are written to `frontend/test-results/screenshots`. Set `HIA_TEST_BROWSER=chrome` to use Chrome.

## Validation

On 23 December 2026, for the redesign, CSV export and report, these passed: 422 backend tests, 83 component tests, both typechecks and builds, Compose validation, all 17 browser tests, the page checks with busy, little and no data, the speed test, and the API verifier on isolated PostgreSQL. `npm audit` reported no known vulnerabilities.

- **Browser tests:** sign-in, every page at 1366×768 and 390×844, each filter and all together, reload and Back, paging, the timeline, a browser in the Cairo time zone against UTC, test activity, the raw event, hostile content, export, printing the report, empty and error states, session end and sign-out. Totals are compared with counts made directly in the isolated database.
- **Workflow tests:** they raise an alert with failed logins and follow it to its evidence, change a rule despite a conflicting edit and show that detection uses it, switch a rule off, filter alerts by rule, take an assessment from request to report, interrupt one and expire one, and compare assessments. `e2e/lab.mjs` stands in for the honeypots, worker and runner.
- **In every browser test:** it fails on a policy violation, a script error, a request to another host, sideways scrolling, or anything in browser storage. An automated accessibility check (axe, WCAG 2.1 A and AA) found no violations.
- **Screenshots:** compared with the mockup for all three amounts of data. The [differences](#differences-from-the-approved-mockup) are listed above.

Two problems were found and fixed. The weekly summary was sometimes too slow because PostgreSQL [compiled its query](web-api.md#security-design). Two pages scrolled sideways on a phone.

Two ingestion tests with deadlines of 50 and 60 ms each failed once while the laptop was busy, and passed in the repeats. That code was not changed. On Windows, start the tests from a folder path with a capital drive letter: with `c:`, Vitest can stop before any test runs.

### Review before the pull request

An independent review on the same day found and fixed four problems: the alert query exceeded its 10-second limit for one very persistent source, some common commands showed their password, a formula could follow a separator inside an exported value, and the overview showed an outdated assessment as current.

After the fixes, 438 backend tests, 84 component tests, all 17 browser tests, both typechecks and builds, Compose validation and the API verifier on isolated PostgreSQL passed. One ingestion test with a 60 ms deadline failed in the first full run and passed in the repeats. The speed test and the page checks with different amounts of data were not repeated.

The web API was then replaced again, on its own, and an assessment of each honeypot stored 8 more labelled test events.

### Speed

SRS target: 95% of requests within 3 seconds. Measured on the development laptop with 10,051 events, the live limits (0.5 CPU, 128 MiB) and 20 requests of each kind:

| Request | Median | 95% |
| --- | --- | --- |
| Overview, all time or 7 days | 300 to 515 ms | 787 ms |
| Overview, week | 319 ms | 1.0 s |
| Events, any page or order | 216 to 292 ms | 697 ms |
| Events, activity | 199 ms | 510 ms |
| Report, 7 or 366 days | 173 to 316 ms | 507 ms |
| Search by source IP, or by all filters | 19 to 29 ms | 95 ms |
| Related activity, event details, filter values | 9 to 37 ms | 153 ms |
| Mixed, 4 at the same time | 756 ms | 2.5 s |

99.7% of 352 requests took less than 3 seconds; the slowest took 4.5 s. An export of 9,383 events took 2.7 s. The web API used at most 60 MiB in this test and 68 MiB in the browser tests, of 128 MiB. These are API times, without drawing the page.

### Laboratory

Only the web API container was replaced. The sign-in page loaded in a real browser with its own fonts, and every new endpoint returned 401 without a session. An assessment of each honeypot was then requested with the assurance command and carried out by `assess.py`. Both passed all 15 checks, which shows that event collection still works. This added 8 labelled test events. The earlier events, the detection settings, the 57 operational events and 0 alerts did not change, and no message was left in the queue.

The new read queries were run once on the live data with the restricted `hia_web` role and took 28 to 143 ms. The web API used 38 MiB. Signed-in pages were tested only in isolation.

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
- An export holds at most 10,000 events, and only one can run at a time. The report lists at most 100 alerts.
- The export and the report are made in the browser window that asked for them. Nothing is stored or sent on a schedule.
- Nothing refreshes automatically except the state of a requested assessment.
- The automated accessibility check does not replace a test with a screen reader.
- The browser tests ran in Edge only.
