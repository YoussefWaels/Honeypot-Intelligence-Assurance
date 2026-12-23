# Managing honeypots

Start, stop, restart, create and remove honeypots on the website's **Honeypots** page (HM-FR-07, HM-FR-08 and HM-FR-09).

## How it works

The website has no access to Docker, on purpose: whoever breaks into it must not control the computer. It only records what is wanted. The runner on the Docker host carries it out.

```text
website records a request (pending)
  -> the runner on the Docker host takes it (running)
  -> Docker starts, stops, creates or removes the honeypot -> succeeded, or failed with a reason
```

The [demo launcher](demo.md#the-quick-way) runs the runner while its window is open. Without the launcher, leave this open in a second terminal:

```powershell
python infrastructure/assurance/assess.py --watch
```

It looks for requests every 3 seconds, and also carries out [requested assessments](assurance.md#requested-assessments).

- **Contents.** A request holds an action and a registered honeypot, or a template and a name. What runs is defined in `infrastructure/honeypots/manage.py`, so a request cannot supply a command, image, port or option.
- **One at a time.** One change per honeypot, and one creation. A honeypot that is being assessed finishes that first.
- **No runner.** A request that nobody takes within 10 minutes is dropped, so nothing stops or disappears long after someone asked. A change that takes longer than 15 minutes counts as failed.

## Actions

| Action | What happens |
| --- | --- |
| Start | The honeypot and its collector are started. It succeeds only once the honeypot listens on all its ports |
| Stop | Asks first. The honeypot is stopped. Its collector keeps running, to deliver what was already recorded |
| Restart | Stop, then start |
| Create | See [templates](#templates). Takes about 40 seconds |
| Remove | Asks first. The honeypot is stopped, and removed only after every event in its log was delivered |

A honeypot that was stopped on the website stays stopped when the laboratory is started with the demo launcher. Starting the laboratory [by hand](setup.md#start) starts both laboratory honeypots in any case.

**What removing deletes.** For a honeypot created on the website: its containers, network, volumes with its own log, and password. Its events, alerts and assessments stay, and its name is still shown with them. This cannot be undone.

The two laboratory honeypots are part of the project's definition. Removing one stops it and takes it off the list, but its log and password stay. To bring it back, run this and then select **Start** on the website:

```powershell
docker compose run --rm --no-deps --entrypoint node raw-event-worker dist/modules/assurance/cli.js register-lab
```

## Templates

| Template | Software | Services |
| --- | --- | --- |
| SSH server | Cowrie | SSH on 2222 |
| Web server | OpenCanary | HTTP with a login page on 8080 |
| File server | OpenCanary | FTP on 2121 |
| Web and file server | OpenCanary | Both |

At most **2** honeypots can be added beside the two of the laboratory, because Docker has 2 GB of memory on the laptop.

A new honeypot uses the same image, limits and security settings as the laboratory honeypot of its type. It gets:

- its own internal network without a way out, so honeypots cannot reach each other, the internet or the database;
- its own collector with its own random password, so its events cannot be mistaken for those of another;
- an ID such as `web-server-3f9a`, which is never used twice.

Its events, alerts, statistics and assessments work like those of the others.

The backend that receives events reads the list of passwords when it starts, so creating or removing a honeypot restarts it for a few seconds. The collectors keep their events meanwhile and send them again.

## Files and commands

An added honeypot belongs to the Compose project of the laboratory. Its definition is in `infrastructure/honeypots/instances/<id>` and its password in `infrastructure/ingestion/secrets/honeypots`. Git ignores both. [Backups](backup.md) include them.

```powershell
python infrastructure/honeypots/manage.py list               # every honeypot and whether it should be running
python infrastructure/honeypots/manage.py up                 # start the added honeypots, except those stopped on the website
python infrastructure/honeypots/manage.py stop               # stop the added honeypots; they keep their data
python infrastructure/honeypots/manage.py process-requests   # carry out what was requested, then exit
```

The demo launcher includes the added honeypots. Plain `docker compose` commands do not know them. **Never use `--remove-orphans`**, which would delete their containers.

## Security

- The website's database role can add requests and read them. It cannot change honeypots or the result of a request. The runner uses the worker's role, which cannot add honeypots without a request.
- Requests are logged with the user's ID, the action and the honeypot.
- Names can contain only letters, numbers, spaces and `. _ ( ) -`. They are never used as the name of a file, container or network.
- If a creation fails or is interrupted, everything it made is deleted, at the latest when the next honeypot is created.

## Limitations

- Existing honeypots that run elsewhere cannot be registered (HM-FR-01), and settings of a honeypot cannot be edited (HM-FR-06). Both are [future work](srs-checklist.md#future-work).
- Honeypots of the same type share one color on the website.
- The status after a start says that the honeypot answered then. Only an assessment checks everything else, so the website shows "Not assessed since it started" until there is one.
