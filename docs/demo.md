# Demo guide

One guided demo of about 12 minutes that shows every core feature on the running laboratory. A window leads through 9 steps. For each step it opens the right page and shows what to **do** and what to **say**.

**Step 2 stores real events.** The attacks and their alerts stay in the database and count as operational, because only [old events](retention.md) can be deleted. Use only this laboratory and the invented passwords.

## Before the presentation

1. Connect the charger, close other programs, and start Docker Desktop.
2. Double-click `demo.cmd` in the repository folder, or run `python infrastructure/demo/present.py`. It starts whatever is missing. Expected: `Services: 9 of 9 running`. Each honeypot added on the website counts two more, and a honeypot that was stopped there stays stopped.
3. Sign in on the website that opens. An unused session ends after 30 minutes.
4. Place the window beside the browser, or on a screen that the audience does not see.

Rehearse once, but **not in the 10 minutes before** the presentation. Until then, a new attack would only continue the earlier alerts. The window checks this and says how long to wait.

## The demo

Press Enter for the next step. Type `r` to repeat a step, a number to go to a step, or `q` to finish. Keep the window open: it also carries out what is requested on the website.

| | Step | What it shows | Expected |
| --- | --- | --- | --- |
| 1 | The idea | Overview of both honeypots | Numbers, activity and busiest sources of the last 7 days |
| 2 | Two live attacks | Collection from two different honeypots, storage and detection | Press Enter once more. **7 alerts** from the break-in and **4 alerts** from the web attack appear in the window within seconds |
| 3 | The alerts | Facts, interpretation, evidence, masking and the unchanged original record | The same alerts on the website |
| 4 | The attacker | Summary of a source IP, all its events, timeline and CSV export | The break-in from the first guess to the last command |
| 5 | The rule engine | 30 rules that can be switched on, off and adjusted | All rules with their limits and history |
| 6 | Can we trust the honeypots? | Assessment on request, report and comparison | After about a minute, 15 checks passed |
| 7 | Managing honeypots | A new honeypot from a template, then stopped and removed | Running after about 40 seconds. Removing takes about 30 seconds |
| 8 | The report | One document for a period, as PDF | The new alerts and the state of both honeypots |
| 9 | Keeping data, and the results | Automatic deletion, measured results and future work | Nothing is changed |

**If time is short,** go through steps 1, 2, 3, 6 and 8, which takes about 6 minutes.

While the assessment or the new honeypot is being prepared, continue talking or go on to the next step. The website shows when it is finished.

### The attack commands

Step 2 runs these two commands. They can also be run by hand:

```powershell
python infrastructure/demo/break_in.py
python infrastructure/demo/web_attack.py
```

- **Break-in.** Five wrong passwords and then the right one for Cowrie, followed by six commands. It raises **Repeated failed authentication**, **Login accepted after failures**, **Login accepted**, **System information collected**, **Download command**, **Attempt to run a stored program** and **Attempt to remove traces**. Cowrie only simulates a system, so nothing is downloaded or run. The account is the public one of the laboratory, and the address in the commands is reserved for documentation.
- **Web attack.** One page view and six logins on OpenCanary's fake login page, with the name of a scanning tool and one text that tries to change a database query. It raises **Web scanning tool**, **Default credentials tried**, **Repeated web logins** and **Injection attempt**. There is no database behind that page.

Each attack comes from a short-lived container on the closed network of its honeypot. If that honeypot has just been assessed, the attack waits up to a minute and a half, so that it is not taken for a test.

### After the demo

After the last step, or with `q`, the window asks whether to stop the laboratory. All data is kept. Never add `-v` to a Compose command, because it deletes the data.

## Without the window

The demo can also be given by hand. [Start the laboratory](setup.md#start), run `python infrastructure/assurance/assess.py --watch` in a second terminal, which carries out what is requested on the website, open <http://127.0.0.1:3100> and use the attack commands above.

## Rehearsed automatically

On 24 December 2026, the whole demo ran on a separate copy of the laboratory without a person: 9 steps, 11 alerts from 11 rules on both honeypots, one assessment that passed, and one honeypot created, stopped and removed. The buttons and links named in the steps were checked in a browser. To repeat it:

```powershell
python infrastructure/validation/lab.py up
python infrastructure/validation/rehearse_demo.py
python infrastructure/validation/lab.py down
```

## Likely questions

- **How fast is it?** At 10 events per second for 5 minutes, all 3,000 events were stored within 2 seconds. With 10,000 events, the slowest measured request took 2.2 seconds.
- **What if a part fails?** Each of the backend, queue, database and worker was stopped for 30 seconds while events arrived. Nothing was lost or stored twice. The first test did lose events, which led to a fix. See [validation](validation.md).
- **Can an attacker reach the database from a honeypot?** No connection from either honeypot succeeded in the tests, by name or address.
- **Does a passed assessment mean the honeypot is secure?** No. It covers only the listed checks, and the report says so.
- **Is this machine learning?** No. The rules are fixed and explainable, so every alert can be traced to its events. Machine learning is outside the scope of the requirements.
- **How long are events kept?** Forever, unless **Settings** says otherwise. Events that support an alert are never deleted automatically.
- **What is missing?** Experiments, and registering honeypots that run elsewhere. They are [future work](srs-checklist.md#future-work).

## If something goes wrong

| Problem | What to do |
| --- | --- |
| `Docker is not running` | Open Docker Desktop, wait until it is ready, then double-click `demo.cmd` again |
| `The attack did not finish` | Type `r` and press Enter to repeat the step. If it fails again, finish and start `demo.cmd` again |
| No alert after an attack | Check the lines that the command printed, and that the rules are switched on under **Detection rules** |
| A request keeps waiting | The demo window was closed. Start `demo.cmd` again |
| Signed out | Sign in again. Filters in the address are kept |
| Anything else | [Problems](setup.md#problems) in the setup guide |
