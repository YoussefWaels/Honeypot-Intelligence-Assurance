# Honeypot assurance foundation (Stage 8.1)

The assurance module (`backend/src/modules/assurance`) records which honeypots exist, runs checks against them and stores the results. This stage contains no real health, configuration, network or pipeline checks. Those belong to Stages 8.2 and 8.3.

## Commands

Apply migration 7, build the image, then run commands from the repository root in PowerShell. Each command runs in a temporary container that reuses the worker's definition and restricted database role, and leaves the running worker alone.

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
| `assess <instance-id>` | Run an assessment and print its result, for example `assess cowrie-lab` |
| `show <assessment-id>` | Print a stored assessment |

Output is JSON, except for `register-lab`. Exit code 0 means the command worked, 1 means it failed or the assessment was interrupted, and 2 means incorrect usage. A completed assessment exits with 0 whatever its overall result, so scripts must read `overallResult`.

## Instance registry

| Field | Content |
| --- | --- |
| `instanceId` | Unique ID |
| `name` | Display name |
| `honeypotType` | `cowrie` or `opencanary` |
| `managementMode` | `managed` if this project deploys and configures it, `external` if it is operated elsewhere |
| `sourceId` | The authenticated ingestion source ID, unique per instance |
| `connection` | Host name or IP address, and optional network name |
| `expectedServices` | Name, protocol and port of each service that should be available |

Unknown fields are rejected, and every value has a narrow format. URLs, user names in addresses and credentials therefore have no valid place. Validation errors never repeat the input.

`sourceId` matches `source_id` on stored events. Source identities are defined only in the backend's secret registry file, not in the database, so there is no foreign key and registration does not confirm that the identity is configured. Registration reads and changes no events.

Registering the same definition again changes nothing. Reusing an instance ID or source ID with a different definition is refused, and there is no update or delete command yet.

## Assessments and results

An assessment is `running`, `completed` or `interrupted`. Each check result has a check ID, category (`health`, `configuration`, `network` or `pipeline`), status, start and end time, evidence and optional recommendation.

The overall result is the first of these that applies:

1. `Failed` if any check failed.
2. `Warning` if any check gave a warning.
3. `Not Assessed` if any check was not assessed, or there were no checks.
4. `Passed` only if every check passed.

`Failed` and `Warning` can hide the fact that other checks were not assessed, so review the individual results.

Only a completed assessment has a completion time and overall result, which the database enforces. Completion also requires every expected check result. Stopping the command marks the assessment `interrupted`. If the process is killed, the assessment stays `running` until its time limit, which is the sum of its check timeouts plus 60 seconds, and is then reported as `interrupted`. The stored state remains `running` in that case, so read assessments through this module rather than directly from the table.

## Adding a check

Implement `AssuranceCheck` from `checks.ts` and replace the matching placeholder in `currentChecks`:

- Provide a unique `id`, a `category` and, if 10 seconds is unsuitable, `timeoutMs` (at most 5 minutes).
- Return a status, evidence and optional recommendation. A `Passed` result needs evidence.
- Return `Not Assessed` when the check cannot run.
- Stop when `signal` aborts.

Checks run one at a time. An error, timeout or unusable result is recorded as `Not Assessed` with a fixed reason, and the remaining checks still run. Error messages are never stored, because they can contain connection details.

Checks must not put credentials or captured content in evidence. As a safety net, text under secret-like names and text that looks like a credential is replaced with `[redacted]`. This cannot recognize every secret.

## Database access

Migration 7 adds `hia.honeypot_instances`, `hia.assessments` and `hia.assessment_check_results`. The application role can:

- read all three tables;
- add instances and check results, but not change or delete them;
- create assessments only as `running`, and then update only their state, completion time and overall result.

This is the application role shared with the worker and API. A separate assurance role would isolate it further.

## Validation - 22 December 2026

All 171 backend tests, typecheck, build and Compose validation passed sequentially. In an isolated temporary PostgreSQL:

- Upgrading a version 6 database to version 7, twice, left existing rows and permissions identical.
- `verify.ts` confirmed registration, conflicts, result rules, expiry and denied operations with the application role, and rolled back its data.
- All commands worked, including unregistered instances, unknown assessments, incorrect usage and an unavailable database.
- An assessment whose process was killed showed no overall result, and was reported as `interrupted` after its time limit.

Migration 7 was then applied to the laboratory database and both instances were registered. One assessment of each completed as `Not Assessed`. Existing events, the queue, volumes and running containers were unchanged, and no service was recreated.

## Limitations

- No result yet says anything about a honeypot's actual condition.
- A check that blocks the Node.js process without yielding cannot be timed out. The assessment is then reported as interrupted after its limit.
- Assessments of the same instance can overlap.
- Assessments have no retention policy, and there is no command to list past ones.
- Anyone who can run the command can register or assess instances. User authentication is planned for Phase 10.
