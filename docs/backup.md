# Backup and restore

`infrastructure/backup/backup.py` saves everything needed to rebuild the laboratory on a clean deployment (NFR-REL-03). It needs Python 3.11 or later and Docker.

**A backup is not encrypted.** It holds passwords, private keys and captured data. It is written outside the repository; keep it private, and copy it to another disk, because a copy on the same disk does not survive the loss of that disk.

## Create

With the laboratory running and no assessment in progress:

```powershell
python infrastructure/backup/backup.py create
```

The result is a new folder `hia-<date>-<time>` in `hia-backups`, next to the repository. Use `--output` for another place. An existing backup is never replaced or deleted, so remove old ones yourself.

The command pauses the collectors for about 15 seconds, waits until the queue is empty, and copies the data. During that time nothing changes the stored events, so the logs, reading positions and database belong together. The honeypots and the website keep running, and the collectors then continue where they stopped.

| Included | Not included |
| --- | --- |
| Database with its roles and permissions | Website sessions: everyone signs in again after a restore |
| Honeypot logs and state, including Cowrie's host keys | The queue, which is empty |
| Collector reading positions and buffers | Docker images and source code. `manifest.json` names the Git commit |
| Passwords, collector credentials and certificates | |
| Honeypots that were [added on the website](honeypot-management.md), with their logs, state and definitions | |

## Check and test

```powershell
python infrastructure/backup/backup.py check <backup folder>   # compares the files with their checksums
python infrastructure/backup/backup.py test <backup folder>    # restores into a disposable copy
```

`test` takes about two minutes and does not touch the running laboratory. It restores into the project `hia-restore-test` on port 3196 and then removes it. It passes only if:

- every table has the same rows and content as the backup;
- the restored collectors read nothing a second time;
- new events from every honeypot are stored;
- the website is ready.

## Restore

A restore needs a clean deployment: this repository at the commit in `manifest.json` or later, the images built as in the [setup guide](setup.md#install), and no secrets or volumes of the laboratory. If any exist, the command changes nothing and names them.

```powershell
python infrastructure/backup/backup.py restore <backup folder>
```

Then [start the laboratory](setup.md#start), including the added honeypots. If the code is newer than the backup, run the `database-migrate` command from the setup guide first. The restored certificate keeps its original expiry date, so [renew it](setup.md#renew-the-certificate) if needed.

To go back to a backup on a computer that still has the laboratory, its volumes and `secrets` folders must be moved or removed first. That deletes everything collected since, so create a new backup before.

## Tested on 23 December 2026

A backup of the running laboratory (164 raw events, 0.3 MiB) paused the collectors for 12 seconds. The restore test passed: 17 tables with 716 rows were identical, nothing was read twice, and 5 new events were stored.

The first version failed this test. Fluent Bit finds its position by the log file's inode, which changes in a restore, so the collectors read 141 events again. The restore now updates it. A damaged file, existing data and a backup folder inside the repository are refused.

On 24 December 2026, a copy of the laboratory with a honeypot added on the website (6,102 raw events, 2.9 MiB) was backed up and restored. 20 tables with 26,435 rows were identical, nothing was read twice, and 7 new events from the 3 honeypots were stored. The collectors were paused for 34 seconds.

The restore was tested on the same computer, not on another one.
