# Automatic deletion of old events

Events can be deleted automatically after 30, 90, 180 or 365 days (NFR-DATA-03). The setting is on the website under **Settings**. It starts on **Forever**, so nothing is deleted until someone changes it.

Before a change is saved, the page shows how many events it would delete and asks for a confirmation. The worker applies a new setting within about a minute, and then once a day. The page shows when it last ran and how many events it deleted.

| Deleted | Kept |
| --- | --- |
| Raw events received before the chosen time, with their normalized form | Events that support an alert, whatever their age |
| | Alerts, assessments, settings, users and honeypots |
| | Test activity labels |
| | Events that still wait for analysis |

**Deleted events still exist elsewhere:** in older [backups](backup.md), and in the log files of the honeypots until those are replaced. OpenCanary keeps three old log files; Cowrie keeps all of them. Messages in the [quarantine](event-ingestion.md#message-quarantine) are not deleted automatically.

After a deletion, statistics and reports for that time count only the events that are left.

## Security

- Neither the website nor the worker can delete from the event tables. The worker may only call one database function, `hia.delete_old_events`. It reads the saved setting itself, deletes at most the given number of events and skips those that support an alert, so its caller cannot choose which events go.
- The website can only add a new setting. Every setting is kept with its time, and each change is logged with the user's ID.
- If two people change the setting at the same time, the second is refused and sees the new numbers.
- The worker deletes 500 events at a time with short pauses, so new events are stored meanwhile.
