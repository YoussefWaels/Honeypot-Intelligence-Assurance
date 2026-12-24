# SRS checklist

The state of all 67 requirements of the Software Requirements Specification on 23 December 2026, checked against its acceptance criteria.

- **Done:** the acceptance criteria are met and were tested.
- **Partly:** some of the criteria are met. The note says what is missing.
- **Postponed:** left out of this version by a scope decision before Phase 10, confirmed on 23 December 2026. Not implemented. See [future work](#future-work).
- **Not done:** not implemented.

| Priority | Total | Done | Partly | Postponed | Not done |
| --- | --- | --- | --- | --- | --- |
| Must Have | 48 | 41 | 2 | 5 | 0 |
| Should Have | 17 | 12 | 1 | 3 | 1 |
| Could Have | 2 | 1 | 0 | 0 | 1 |
| **Total** | 67 | 54 | 3 | 8 | 2 |

**The main gap.** Five Must Have requirements are postponed: registering honeypots that run elsewhere, and the four for experiment management. The SRS counts them as required for the MVP, so the reduced scope needs the agreement of whoever accepts the project.

## 1. Platform access

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| ACC-FR-01 | Sign in and out | Must | Done | [Web API](web-api.md#security-design) |
| ACC-FR-02 | Protected functions need an authorized user | Must | Done | Every protected endpoint was tested without a session. There is one role, administrator |

## 2. Honeypot management

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| HM-FR-01 | Register existing instances | Must | Postponed | Honeypots created from a template are registered automatically. Of the existing ones, only the two of the laboratory can be registered, with the [`register-lab` command](assurance.md#registry-and-stored-results) |
| HM-FR-02 | Validate configuration and test connectivity | Must | Done | [Assessment](assurance.md#checks). An unreachable honeypot is shown as unavailable |
| HM-FR-03 | List of all instances | Must | Done | [Honeypots page](frontend.md#pages) |
| HM-FR-04 | Details without secrets | Must | Done | Type, address, management mode, status and last assessment. Secrets cannot be entered in the registry |
| HM-FR-05 | Operational status | Must | Done | [Healthy, warnings, unavailable and unknown](frontend.md#what-the-statuses-mean), updated by each assessment |
| HM-FR-06 | Update integration settings | Should | Postponed | |
| HM-FR-07 | Start, stop and restart managed instances | Should | Done | [On the website](honeypot-management.md#actions). It has no access to Docker; the runner on the host carries it out |
| HM-FR-08 | Deploy from templates | Could | Done | [Four templates](honeypot-management.md#templates), at most 2 added honeypots |
| HM-FR-09 | Remove a registration | Must | Done | [On the website](honeypot-management.md#actions). Events, alerts and assessments stay |

## 3. Integration and data collection

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| DC-FR-01 | Cowrie adapter | Must | Done | [Normalization](event-normalization.md#cowrie-adapter-stage-62) |
| DC-FR-02 | OpenCanary adapter | Must | Done | [Normalization](event-normalization.md#opencanary-adapter-stage-63), through its log file |
| DC-FR-03 | Collect from several instances | Must | Done | [Tested](validation.md#results) with each honeypot stopped in turn |
| DC-FR-04 | Common event structure | Must | Done | [Common event model](event-normalization.md) |
| DC-FR-05 | Keep the raw data | Must | Done | The exact text is stored and can be opened from each event |
| DC-FR-06 | Source instance and type | Must | Done | Taken from the collector's credentials, not from the event |
| DC-FR-07 | Isolate malformed events | Must | Done | [Tested](validation.md#results) |
| DC-FR-08 | Identify duplicate deliveries | Should | Done | [Tested on the whole pipeline](validation.md#after-the-code-review). A [log line](event-ingestion.md#repeated-log-lines) that a collector sends again is stored once, and equal events on different lines are kept |
| DC-FR-09 | Retry after connection failures | Should | Done | Retries every 5 seconds at most, without a limit. An assessment reports a lasting failure; there is no automatic notification |

## 4. Attack intelligence and analysis

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| AI-FR-01 | Statistics | Must | Done | [Overview](frontend.md#overview) |
| AI-FR-02 | Detection rules | Must | Done | [30 rules](intelligence.md#the-rules), each can be switched on or off |
| AI-FR-03 | Configurable threshold and window | Must | Done | For each rule, on the [detection rules page](frontend.md#detection-rules) |
| AI-FR-04 | Correlate across honeypots | Must | Done | By source IP and time, on the [alert page](frontend.md#alerts) |
| AI-FR-05 | Explained alerts with evidence | Must | Done | [Alert page](frontend.md#alerts) |
| AI-FR-06 | Summaries for a source IP | Should | Done | [Tested on the whole pipeline](validation.md#after-the-code-review). The [summary](frontend.md#source-ip-summary) has event types, services, times and honeypots of any address |
| AI-FR-07 | Consolidated view of related events | Should | Done | [Event explorer](frontend.md#event-explorer): timeline, same source IP, same session |

## 5. Honeypot assurance and validation

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| HA-FR-01 | Start an assessment | Must | Done | From the website or by command. The [runner](assurance.md#start-the-assessment-runner) must be active |
| HA-FR-02 | Check the configuration | Must | Done | [Checks](assurance.md#checks) |
| HA-FR-03 | Check expected services | Must | Done | [Checks](assurance.md#checks) |
| HA-FR-04 | Controlled test interaction | Must | Done | [Event collection](assurance.md#event-collection) |
| HA-FR-05 | Test event normalized and stored correctly | Must | Done | [Event collection](assurance.md#event-collection) |
| HA-FR-06 | Report with results and evidence | Must | Done | A report that lacks expected checks is never shown as passed |
| HA-FR-07 | Scheduled reassessment | Should | Not done | Assessments are started by hand. History and comparison exist |
| HA-FR-08 | Tests for signs that reveal a honeypot | Could | Not done | |

## 6. Experiment management

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| EM-FR-01 | Create and update experiments | Must | Postponed | |
| EM-FR-02 | Select registered honeypots | Must | Postponed | |
| EM-FR-03 | Status and time period | Must | Postponed | |
| EM-FR-04 | Link collected events | Must | Postponed | [Test activity labels](assurance.md#test-activity-labels) were prepared for this |
| EM-FR-05 | Notes and manual links | Should | Postponed | |
| EM-FR-06 | Compare experiments | Should | Postponed | |

## 7. Dashboard and reporting

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| DR-FR-01 | Overview dashboard | Must | Done | [Overview](frontend.md#overview) |
| DR-FR-02 | Recent events and timelines | Must | Done | [Event explorer](frontend.md#event-explorer) |
| DR-FR-03 | Search and filter | Must | Done | [Event explorer](frontend.md#event-explorer) |
| DR-FR-04 | Event details and raw data | Must | Done | [Event explorer](frontend.md#event-explorer) |
| DR-FR-05 | Alerts and evidence | Must | Done | [Alerts](frontend.md#alerts) |
| DR-FR-06 | Assurance results and history | Must | Done | [Assurance](frontend.md#assurance) |
| DR-FR-07 | CSV export | Should | Done | Up to 10,000 events. On purpose, values that look like passwords are masked |
| DR-FR-08 | Downloadable reports | Should | Done | For a period, [printed or saved as PDF](frontend.md#report). Not for experiments, which do not exist |

## 8. Non-functional requirements

| ID | Requirement | Priority | State | Evidence or what is missing |
| --- | --- | --- | --- | --- |
| NFR-SEC-01 | Protect passwords and secrets | Must | Partly | User passwords are hashed; secrets are masked and kept out of logs. At rest, the integration secrets and [backups](backup.md) are protected only by file access, not encrypted |
| NFR-SEC-02 | Isolate the honeypots | Must | Done | [Tested](validation.md#results) |
| NFR-SEC-03 | Encrypted communication | Must | Done | Collectors use HTTPS and reject untrusted certificates. The website uses plain HTTP and is reachable only from this computer |
| NFR-SEC-04 | Untrusted data is only data | Must | Done | Hostile event content was tested in the API and in a real browser |
| NFR-SEC-05 | Audit records | Should | Partly | Sign-ins, raw views, exports, settings changes and requests are logged with time and user ID, but only in the container log, which is rotated |
| NFR-PERF-01 | 10 events per second, 95% stored within 5 seconds | Must | Done | [100% within 1.01 seconds](validation.md#results) |
| NFR-PERF-02 | 95% of requests within 3 seconds | Should | Done | [100% within 2.52 seconds](validation.md#website-speed-nfr-perf-02) |
| NFR-REL-01 | One honeypot fails | Must | Done | [Tested](validation.md#results) |
| NFR-REL-02 | Resume after connection failures | Must | Done | [Nothing lost in outages of up to 2 minutes](validation.md#stopped-services-nfr-rel-02). Longer ones were not tested. Assessments report gaps |
| NFR-REL-03 | Backup and restore | Should | Done | [Tested](backup.md#tested-on-23-december-2026) on a clean copy |
| NFR-DATA-01 | Traceable, unchanged records | Must | Done | The application cannot change stored raw events, and each normalized event points to its own. Only [automatic deletion](retention.md) removes old ones, and never those that support an alert |
| NFR-DATA-02 | Consistent time | Must | Done | Stored in UTC, with the original timestamp kept |
| NFR-DATA-03 | Retention periods | Should | Done | [Automatic deletion](retention.md) after 30 to 365 days. Off until someone chooses a period |
| NFR-USE-01 | Consistent interface for the main workflows | Must | Done | Honeypots are [created and registered](honeypot-management.md#templates), events reviewed and assessments run on the website. Only the laboratory's own two are registered with a [setup command](setup.md#install) |
| NFR-USE-02 | Clear error messages | Should | Done | [Website](frontend.md) and [setup guide](setup.md#problems) |
| NFR-MAINT-01 | Independent adapters | Must | Done | [Common interface](event-normalization.md) with separate tests |
| NFR-MAINT-02 | Documentation | Should | Done | [Setup](setup.md), [architecture](architecture.md), [event model and adapters](event-normalization.md) |
| NFR-PORT-01 | Docker deployment on Linux | Must | Partly | The [setup guide](setup.md) was tested with Docker Desktop on Windows. A native Linux host was not tested |

## Future work

The postponed requirements. Phase 9 was skipped, so none of this exists in the code beyond what the last column says.

| Priority | Requirement | What exists already |
| --- | --- | --- |
| Must | HM-FR-01 Register existing honeypots | A setup command for the two laboratory honeypots, and the registration of honeypots created from a template |
| Must | EM-FR-01 Create and update experiments | Nothing |
| Must | EM-FR-02 Select registered honeypots for an experiment | Nothing |
| Must | EM-FR-03 Record an experiment's status and time period | Nothing |
| Must | EM-FR-04 Link collected events to an experiment | [Test activity labels](assurance.md#test-activity-labels) accept the purpose `experiment` |
| Should | HM-FR-06 Update integration settings | Nothing |
| Should | EM-FR-05 Experiment notes and manual links | Nothing |
| Should | EM-FR-06 Compare experiments | Nothing |

All of them need a database migration and new permissions for the website's database role. Registering a honeypot that runs elsewhere also needs a safe way to hand over its collector's credentials.
