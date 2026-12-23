# Demo guide

A demonstration of about 10 minutes on the running laboratory. It shows both halves of the project: **attack intelligence** (what did attackers do?) and **honeypot assurance** (can we trust the honeypots and the data?).

## Before the demo

1. [Start the laboratory](setup.md#start) and sign in once at <http://127.0.0.1:3100>. An unused session ends after 30 minutes.
2. In a second terminal, start the runner and leave it open:

   ```powershell
   python infrastructure/assurance/assess.py --watch
   ```

3. On **Assurance**, request an assessment of both honeypots. After a minute both should show 15 passed checks. If not, the page names the problem.
4. Optional: [create a backup](backup.md#create).

**Step 3 of the demo stores real events.** The failed logins and their alert stay in the database and count as operational, because the platform cannot delete events. Use only this laboratory and the invented passwords.

## The demo

| | Do | Say |
| --- | --- | --- |
| 1 | Open **Overview** | Two different honeypots, Cowrie (SSH) and OpenCanary (web and FTP), in one place. The project's own tests are left out of these numbers |
| 2 | Open **Alerts**, then **Detection rule** | The rule is simple and explainable: 5 failed logins from one address within 60 seconds. It can be changed, and every version is kept |
| 3 | In a third terminal: `python infrastructure/demo/failed_logins.py` | An attacker guesses passwords. The command sends 6 failed SSH logins to Cowrie, which is reachable only on its isolated network |
| 4 | Go back to **Alerts** and reload | The alert appears within seconds: honeypot, collector, queue, database and detection all worked |
| 5 | Open the alert | "What was observed" holds facts, "What this may mean" holds interpretation. The evidence lists each login |
| 6 | Open one evidence event | Every field, the honeypot it came from, and the original raw event. The password is masked until the raw event is shown on purpose |
| 7 | Open **Events**, filter by the source IP, switch to the timeline | All filters work together. **Export CSV** saves exactly these events |
| 8 | Open **Assurance** and request an assessment | The website only records the request. The runner on the host carries it out, so the website needs no control over Docker |
| 9 | Open the new report | 15 checks: services, isolation, privileges, and one test event followed through every step. "Not assessed" is never shown as passed |
| 10 | Open **History** and compare two assessments | It shows what changed since the last time |
| 11 | Open **Report**, choose 24 hours, **Print or save as PDF** | Attack activity and the state of the honeypots in one document |

If steps 3 to 5 are repeated, wait more than a minute first. Logins that continue without a break belong to the same alert.

## Likely questions

- **How fast is it?** At 10 events per second for 5 minutes, all 3,000 events were stored within 1.01 seconds. With 10,000 events, all measured requests finished within 2.52 seconds.
- **What if a part fails?** Each of the backend, queue, database and worker was stopped for 30 seconds while events arrived. Nothing was lost or stored twice. The first test did lose events, which led to a fix. See [validation](validation.md).
- **Can an attacker reach the database from a honeypot?** No connection from either honeypot succeeded in the tests, by name or address.
- **Does a passed assessment mean the honeypot is secure?** No. It covers only the listed checks, and the report says so.
- **What is missing?** Experiments and managing honeypots on the website. The [SRS checklist](srs-checklist.md) lists the state of every requirement.

## If something goes wrong

| Problem | What to do |
| --- | --- |
| No alert after step 3 | Check that all six logins were "refused, as expected", and that the rule still needs at most 6 failures |
| Assessment keeps waiting | The runner is not active. Start it again |
| Signed out | Sign in again. Filters in the address are kept |
| Anything else | [Problems](setup.md#problems) in the setup guide |
