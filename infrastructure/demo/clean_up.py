"""Delete what the demo stored, so that the next one starts without it. The demo does this itself after its last step.

  python infrastructure/demo/clean_up.py                                   demos that were ended without deleting
  python infrastructure/demo/clean_up.py --from "2026-12-24 03:40" --to "2026-12-24 04:00"    a demo at that time, in local time
  python infrastructure/demo/clean_up.py --everything                      all collected data, for a completely empty start

It shows what it found and asks before it deletes. Of a demo it deletes only:

- the events of its two attacks, recognized by the invented passwords and the name of the scanning tool, with their alerts,
- the assessments that were requested on the website meanwhile, with their test events,
- the honeypots that were created on the website meanwhile, with everything they recorded.

--everything deletes all events, alerts, assessments and added honeypots. It keeps the users, the two laboratory honeypots, the rules and
all other settings. Deleted data exists only in backups afterwards, and in the honeypots' own logs. See docs/demo.md.
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import UUID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infrastructure" / "assurance"))
import assess  # noqa: E402
import break_in  # noqa: E402
import web_attack  # noqa: E402

manage = assess.manage
ERRORS = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
SETTLE_SECONDS, QUIET_SECONDS = 90, 6
# The kinds of records found, and how they are named to the user.
KINDS = {"alerts": "alert", "events": "event", "assessments": "assessment", "honeypots": "added honeypot"}


def literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def array(values, kind):
    return f"ARRAY[{', '.join(literal(value) for value in values)}]::{kind}[]"


# --- When demos took place. Kept on this computer until their data is deleted.


def record(lab):
    return lab.infrastructure / "demo" / "runtime" / "runs.json"


def runs(lab):
    try:
        return json.loads(record(lab).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []


def begin(lab):
    """Record that a demo begins, and return what extend() needs."""
    moment = break_in.query(lab.project, "SELECT to_json(clock_timestamp())#>>'{}';")
    assess.save(record(lab), [*runs(lab), [moment, moment]])
    return moment, time.monotonic()


def extend(lab, run):
    """The demo is still going on. Called every few seconds, so that a closed window does not lose track of it."""
    moment, started = run
    ends = datetime.fromisoformat(moment) + timedelta(seconds=time.monotonic() - started)
    assess.save(record(lab), [[start, ends.isoformat() if start == moment else end] for start, end in runs(lab)])


# --- What to delete.

FIND = """
WITH period(starts, ends) AS (VALUES {periods}),
event AS MATERIALIZED (
  SELECT r.publication_id AS id, r.source_id, r.honeypot_type, r.raw_event, COALESCE(n.occurred_at, r.received_at) AS at, n.session_id, n.source_ip,
    n.attributes->>'password' AS password, n.attributes->>'username' AS username,
    n.attributes#>>'{{logdata,USERNAME}}' AS web_username, n.attributes#>>'{{logdata,USERAGENT}}' AS tool
  FROM hia.raw_events r LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id),
created AS (SELECT DISTINCT o.instance_id FROM hia.honeypot_operations o JOIN period p ON o.requested_at BETWEEN p.starts AND p.ends WHERE o.action = 'create'),
assessment AS (
  SELECT q.assessment_id AS id FROM hia.assessment_requests q JOIN period p ON q.requested_at BETWEEN p.starts AND p.ends WHERE q.assessment_id IS NOT NULL
  UNION SELECT a.assessment_id FROM hia.assessments a JOIN created USING (instance_id)),
request AS (
  SELECT q.request_id AS id FROM hia.assessment_requests q JOIN period p ON q.requested_at BETWEEN p.starts AND p.ends
  UNION SELECT q.request_id FROM hia.assessment_requests q JOIN created USING (instance_id)),
chosen AS (
  SELECT e.id FROM event e JOIN hia.honeypot_instances i USING (source_id) JOIN created USING (instance_id)
  UNION SELECT e.id FROM event e JOIN (
    SELECT DISTINCT l.source_id, l.session_id FROM event l JOIN period p ON l.at BETWEEN p.starts AND p.ends
    WHERE l.honeypot_type = 'cowrie' AND l.password = ANY ({passwords})) attack USING (source_id, session_id)
  UNION SELECT e.id FROM event e JOIN period p ON e.at BETWEEN p.starts AND p.ends WHERE e.honeypot_type = 'opencanary' AND e.tool = {tool}
  -- The test events of the assessments, recognized like testActivitySql in the backend does.
  UNION SELECT e.id FROM event e JOIN hia.honeypot_instances i USING (source_id) JOIN hia.test_activities t USING (instance_id) JOIN assessment a ON a.id = t.assessment_id
    WHERE e.at >= t.starts_at AND e.at < t.ends_at AND (t.source_ip = e.source_ip OR t.marker IN (e.username, e.web_username, e.tool)
      OR EXISTS (SELECT 1 FROM event m WHERE m.source_id = e.source_id AND m.session_id = e.session_id AND m.source_ip = e.source_ip
        AND m.at >= t.starts_at AND m.at < t.ends_at AND t.marker IN (m.username, m.web_username, m.tool))))
"""
EVERYTHING = """
WITH event AS (SELECT publication_id AS id, raw_event, received_at AS at FROM hia.raw_events), chosen AS (SELECT id FROM event),
created AS (SELECT instance_id FROM hia.honeypot_operations WHERE action = 'create' UNION SELECT instance_id FROM hia.honeypot_instances WHERE template IS NOT NULL),
assessment AS (SELECT assessment_id AS id FROM hia.assessments), request AS (SELECT request_id AS id FROM hia.assessment_requests)
"""
RESULT = """
SELECT json_build_object(
  'events', (SELECT COALESCE(json_agg(id), '[]') FROM chosen),
  'alerts', (SELECT COALESCE(json_agg(DISTINCT v.alert_id), '[]') FROM hia.detection_alert_evidence v JOIN chosen ON chosen.id = v.raw_event_id),
  'assessments', (SELECT COALESCE(json_agg(id), '[]') FROM assessment),
  'requests', (SELECT COALESCE(json_agg(id), '[]') FROM request),
  'honeypots', (SELECT COALESCE(json_agg(instance_id), '[]') FROM created),
  -- As the assessment reads them from the honeypot's log.
  'lines', (SELECT COALESCE(json_object_agg(encode(sha256(convert_to(raw_event #>> '{}', 'UTF8')), 'hex'), at), '{}') FROM event JOIN chosen USING (id)));
"""


def find(lab, periods=None):
    """The IDs of what belongs to demos in these periods; of everything if there are none given."""
    if periods is None:
        return json.loads(break_in.query(lab.project, EVERYTHING + RESULT))
    values = ", ".join(f"({literal(starts)}::timestamptz, {literal(ends)}::timestamptz)" for starts, ends in periods)
    passwords = array([*break_in.GUESSES, break_in.account()["password"]], "text")
    question = FIND.format(periods=values, passwords=passwords, tool=literal(web_attack.TOOL))
    return json.loads(break_in.query(lab.project, question + RESULT))


# --- Deleting.

DELETE = """
BEGIN;
-- No analysis at the same time, or an alert could refer to an event that is being deleted.
SELECT pg_advisory_xact_lock(hashtext('hia_automatic_analysis'));
CREATE TEMP TABLE event ON COMMIT DROP AS SELECT unnest({events}) AS id;
CREATE TEMP TABLE alert ON COMMIT DROP AS SELECT DISTINCT alert_id AS id FROM hia.detection_alert_evidence WHERE raw_event_id IN (SELECT id FROM event);
CREATE TEMP TABLE stream ON COMMIT DROP AS SELECT DISTINCT rule_revision_id, source_id, source_ip FROM hia.analysis_events WHERE raw_event_id IN (SELECT id FROM event);
DELETE FROM hia.detection_alert_evidence WHERE alert_id IN (SELECT id FROM alert);
DELETE FROM hia.detection_alerts WHERE alert_id IN (SELECT id FROM alert);
DELETE FROM hia.analysis_events WHERE raw_event_id IN (SELECT id FROM event);
-- What the rules remember of an address goes back to its last remaining event, so that the next demo raises its alerts at once.
DELETE FROM hia.analysis_streams s USING stream WHERE (s.rule_revision_id, s.source_id, s.source_ip) = (stream.rule_revision_id, stream.source_id, stream.source_ip);
INSERT INTO hia.analysis_streams (rule_revision_id, source_id, source_ip, last_seen, alert_active)
  SELECT s.rule_revision_id, s.source_id, s.source_ip, max(e.analysis_time), EXISTS (
    SELECT 1 FROM hia.detection_alerts a WHERE a.rule_revision_id = s.rule_revision_id AND a.source_ip = s.source_ip AND s.source_id IN (a.source_id, '*')
      AND a.observed_to > max(e.analysis_time) - a.window_seconds * interval '1 second')
  FROM stream s JOIN hia.analysis_events e USING (rule_revision_id, source_id, source_ip) WHERE e.step = 2 GROUP BY 1, 2, 3;
DELETE FROM hia.normalization_failures WHERE raw_event_id IN (SELECT id FROM event);
DELETE FROM hia.normalized_events WHERE raw_event_id IN (SELECT id FROM event);
DELETE FROM hia.raw_events WHERE publication_id IN (SELECT id FROM event);
DELETE FROM hia.assessment_requests WHERE request_id = ANY ({requests});
DELETE FROM hia.test_activities WHERE assessment_id = ANY ({assessments}) OR instance_id = ANY ({honeypots});
DELETE FROM hia.assessment_check_results WHERE assessment_id = ANY ({assessments});
DELETE FROM hia.assessments WHERE assessment_id = ANY ({assessments});
DELETE FROM hia.honeypot_operations WHERE instance_id = ANY ({honeypots});
DELETE FROM hia.honeypot_instances WHERE instance_id = ANY ({honeypots}) AND template IS NOT NULL;
{more}
COMMIT;
"""
# Not part of any demo.
REST = """DELETE FROM hia.quarantined_messages;
DELETE FROM hia.test_activities;
DELETE FROM hia.retention_runs;
DELETE FROM hia.analysis_events;
DELETE FROM hia.analysis_streams;"""


def settle(lab):
    """Wait until every event that is on its way is stored and analysed. Otherwise it would arrive after the deletion."""
    question = "SELECT (SELECT count(*) FROM hia.raw_events), EXISTS (SELECT 1 FROM hia.normalized_events WHERE analysis_pending);"
    deadline, last = time.monotonic() + SETTLE_SECONDS, None
    while time.monotonic() < deadline:
        now = break_in.query(lab.project, question)
        if now == last and now.endswith("|f"):
            return
        last = now
        time.sleep(QUIET_SECONDS)
    raise RuntimeError(
        "Events are still arriving or waiting for analysis, so nothing was deleted. Try again in a minute"
    )


def delete(lab, found, everything=False):
    """Delete exactly what find() returned."""
    for instance_id in set(found["honeypots"]) & set(lab.added()):
        manage.discard(lab, instance_id)
    # First, because an assessment would report a line without a stored event as lost.
    lines = assess.deleted_lines(lab)
    assess.save(assess.deleted_record(lab), {**lines, **found["lines"]})
    ids = {name: array(map(UUID, found[name]), "uuid") for name in ("events", "assessments", "requests")}
    try:
        break_in.query(
            lab.project,
            DELETE.format(**ids, honeypots=array(found["honeypots"], "text"), more=REST if everything else ""),
        )
    except ERRORS:
        assess.save(assess.deleted_record(lab), lines)
        raise


def summary(found):
    counts = [(len(found[kind]), name) for kind, name in KINDS.items() if found[kind]]
    return ", ".join(f"{count} {name}{'' if count == 1 else 's'}" for count, name in counts) or "nothing"


def delete_recorded(lab):
    """Delete the data of every demo that is recorded, and forget them. Returns what was deleted, in words."""
    if not (periods := runs(lab)):
        return "nothing"
    settle(lab)
    found = find(lab, periods)
    delete(lab, found)
    record(lab).unlink()
    return summary(found)


def local(text):
    return datetime.fromisoformat(text).astimezone(timezone.utc).isoformat()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from", dest="starts", type=local, metavar="TIME", help="when the demo began, in local time")
    parser.add_argument("--to", dest="ends", type=local, metavar="TIME", help="when it ended")
    parser.add_argument("--everything", action="store_true", help="delete all collected data, not only that of demos")
    parser.add_argument("--yes", action="store_true", help="do not ask")
    parser.add_argument("--project", default=break_in.PROJECTS[0], choices=[break_in.PROJECTS[0], "hia-validation"])
    options = parser.parse_args()
    if bool(options.starts) != bool(options.ends) or (options.starts and options.everything):
        parser.error("--from and --to belong together, and exclude --everything")
    lab = manage.Lab()
    if options.project != lab.project:
        sys.path.insert(0, str(ROOT / "infrastructure" / "validation"))
        from manage_honeypots import COPY as lab
    periods = None if options.everything else [[options.starts, options.ends]] if options.starts else runs(lab)
    if periods == []:
        print("No demo is waiting to be deleted.")
        return
    settle(lab)
    found = find(lab, periods)
    print(f"Found: {summary(found)}.")
    if not options.yes and input("Delete this for good? [y/N] ").strip().lower() != "y":
        print("Nothing was deleted.")
        return
    delete(lab, found, options.everything)
    if not options.starts:
        record(lab).unlink(missing_ok=True)
    print("Deleted.")


if __name__ == "__main__":
    os.environ["PYTHONUTF8"] = "1"
    try:
        main()
    except ERRORS as error:
        sys.exit(f"{error if isinstance(error, RuntimeError) else type(error).__name__}")
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nNothing was deleted.")
