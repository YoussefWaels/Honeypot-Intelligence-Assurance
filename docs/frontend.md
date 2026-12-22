# Web interface (Stage 10.2)

The administrator interface for attack intelligence and honeypot assurance. It is a React application in `frontend/`, served by the [web API](web-api.md) at the same address. It needs no container of its own and no CORS.

## Open it

With the web API running and a [user created](web-api.md#create-the-first-user), open <http://127.0.0.1:3100> in Chrome, Edge or Firefox on this computer and sign in.

After changing the frontend or the web API:

```powershell
docker compose -f infrastructure/compose.yaml --profile web build web-api
docker compose -f infrastructure/compose.yaml --profile web up -d --no-deps --wait web-api
```

## Pages

| Page | Content | State |
| --- | --- | --- |
| Overview | Events, alerts and healthy honeypots, event activity, instances and recent alerts | First version |
| Honeypots | List, and details with the latest assessment's checks, findings and evidence. View only | Complete |
| Events | List with period, honeypot, source IP and test activity filters, and a details panel | Simple list; completed in 10.3 |
| Alerts | List with the same filters, and a details panel | Simple list; completed in 10.4 |
| Assurance | Assessment history of one honeypot | Simple list; completed in 10.4 |

Test activity is left out unless you include it. Times are shown in local time; the switch in the top bar changes to UTC. Daily chart bars are always UTC days.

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
- **Expiry:** when the API refuses the session, or the idle or absolute limit passes, all loaded data is removed and the sign-in page explains why. The page never requests data in the background on a timer, because that would keep an unattended session alive. Use **Refresh** for new data.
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
| `src/components/ui/` | Basic shadcn/ui-style components. Panels use the browser's own dialog, because the usual library adds inline styles that the page policy blocks |
| `src/components/` | Table and pages, status, number card, filters, time, chart, and loading, empty and error states |
| `src/pages/` | One file per page |
| `tests/`, `e2e/` | Component tests and browser tests |

### Browser test

This starts an in-memory database with synthetic data, creates a temporary user with a random password, runs the web image with its live limits, tests it with Microsoft Edge, and removes everything. It never contacts the live services.

```powershell
docker compose -f infrastructure/compose.yaml --profile web build web-api
python infrastructure/phase75/verify_web.py
```

Screenshots are written to `frontend/test-results/screenshots`. Set `HIA_TEST_BROWSER=chrome` to use Chrome.

## Validation

On 22 December 2026, these passed in sequence: 361 backend tests, 22 component tests, both typechecks and builds, and Compose validation. `npm audit` reported no known vulnerabilities.

The 7 browser tests cover sign-in with the keyboard, every page at 1366×768 and 390×844, hostile content, filters and paging, the chart against its table, focus, session end, sign-out and the back button. Each also fails on a policy violation, a script error, a request to another host, or anything in browser storage. An automated accessibility check (axe, WCAG 2.1 A and AA) found no violations. The web API's memory peaked at 101 MiB of 128 MiB across the runs.

In the laboratory only the web API container was replaced. The sign-in page loaded in a real browser, `/api` still returned 401 without a session, and both honeypots passed a full assessment. That added 8 labelled test events; operational statistics stayed at 57 events. Signed-in pages were tested only in isolation.

## Limitations

- On a phone, wide tables scroll sideways inside their card.
- Filters are not kept in the address, so a reload resets them.
- There is no automatic refresh.
- The automated accessibility check does not replace a test with a screen reader.
- The browser tests ran in Edge only.
