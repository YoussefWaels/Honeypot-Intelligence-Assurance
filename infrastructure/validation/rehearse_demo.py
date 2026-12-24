"""Run the whole demo without a person, on the disposable copy of lab.py. It never contacts the live laboratory.

  python infrastructure/validation/lab.py up
  python infrastructure/validation/rehearse_demo.py
  python infrastructure/validation/lab.py down

It goes through every step of infrastructure/demo/present.py, sends both attacks, and requests on the website what the presenter would.
Afterwards every table must hold exactly what it held before the demo. A second demo follows at once: it must raise the same alerts, is
ended early without deleting, and is cleaned up by hand. A visitor who comes meanwhile must stay, and an assessment must still pass.
At last, clean_up.py --everything must leave only the users, the laboratory honeypots and the settings.
"""

import json
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "infrastructure" / part) for part in ("demo", "assurance", "validation")]
import manage_honeypots as website  # noqa: E402
import present  # noqa: E402

VISITOR = "an-ordinary-visitor"
# Signing in and using the website changes these. Nothing of the demo is in them.
IGNORED = {"web_sessions"}
# What remains when everything is deleted.
SETTINGS = {
    "analysis_configuration",
    "detection_rule_settings",
    "honeypot_instances",
    "retention_settings",
    "schema_migrations",
    "web_users",
}
opened, shown, site = [], [], None


def until(find, seconds, problem):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := find():
            return found
        time.sleep(2)
    raise SystemExit(f"FAIL: {problem}")


def assessment():
    request = site.send("POST", "/honeypots/cowrie-lab/assessment-requests")
    website.require("requestId" in request, f"assessment refused: {request}")
    latest = lambda: site.send("GET", "/honeypots/cowrie-lab/assessment-requests/latest")["request"]
    done = until(
        lambda: latest()["state"] in ("completed", "failed") and latest(), 180, "the assessment did not finish"
    )
    website.require(done["state"] == "completed", f"assessment ended as {done}")


def honeypot(*actions):
    """Create one, and then for example stop and remove it, carried out by the demo's own runner."""

    def finished(operation):
        website.require("operationId" in operation, f"refused: {operation}")
        find = lambda: next(
            item
            for item in site.send("GET", "/honeypot-operations")["items"]
            if item["operationId"] == operation["operationId"]
        )
        result = until(lambda: find()["state"] in ("succeeded", "failed") and find(), 180, "the runner did not answer")
        website.require(result["state"] == "succeeded", f"{operation['action']} ended as {result}")
        return result["instanceId"]

    created = finished(site.send("POST", "/honeypots", {"template": "web-server", "name": "Demo"}))
    for action in actions:
        finished(site.send("POST", f"/honeypots/{created}/operations", {"action": action}))


def visit():
    """An event that does not belong to the demo."""
    before = website.events("opencanary-lab")
    request = f"GET /index.html HTTP/1.0\r\nHost: opencanary\r\nUser-Agent: {VISITOR}\r\n\r\n"
    website.require(website.visit("opencanary", "opencanary_lab", 8080, request.encode()), "the visit failed")
    website.wait_events("opencanary-lab", before)


def settled():
    """Wait until everything is stored and analysed."""
    count = "SELECT count(*) FROM hia.raw_events;"
    pending = "SELECT count(*) FROM hia.normalized_events WHERE analysis_pending;"
    query = lambda text: present.break_in.query(website.PROJECT, text)

    def quiet():
        stored = query(count)
        time.sleep(6)
        return stored == query(count) and query(pending) == "0"

    until(quiet, 90, "the events were not analysed")


def tables():
    """Every row of every table, as text."""
    query = lambda text: present.break_in.query(website.PROJECT, text)
    names = query("SELECT tablename FROM pg_tables WHERE schemaname = 'hia' ORDER BY 1;").split()
    return {
        name: set(json.loads(query(f"SELECT COALESCE(json_agg(t::text), '[]') FROM hia.{name} t;")))
        for name in names
        if name not in IGNORED
    }


def require_unchanged(before, after):
    """Only what visitors caused may be new. The same address had visited before, so its analysis state moved on."""
    visits = [row.strip("(").split(",")[0] for row in after["raw_events"] if VISITOR in row]
    for name in before:
        lost, new = before[name] - after[name], after[name] - before[name]
        print(f"  {name:<28}{len(before[name]):>5} rows before, {len(after[name]):>5} after")
        if name == "analysis_streams":
            website.require(len(lost) == len(new), f"{name}: {len(lost)} rows lost, {len(new)} left behind")
            continue
        website.require(not lost, f"{name}: {len(lost)} rows are missing, such as {next(iter(lost), '')[:300]}")
        rest = [row for row in new if not any(key in row for key in visits)]
        website.require(
            not rest, f"{name}: {len(rest)} rows of the demo are left, such as {next(iter(rest), '')[:300]}"
        )


def clean_up(*options):
    script = str(ROOT / "infrastructure/demo/clean_up.py")
    result = subprocess.run(
        [sys.executable, script, "--project", website.PROJECT, "--yes", *options], capture_output=True, text=True
    )
    print(result.stdout, result.stderr)
    website.require(result.returncode == 0, "clean_up.py failed")


def everything(before):
    clean_up("--everything")
    after = tables()
    left = {name for name, rows in after.items() if rows}
    website.require(left == SETTINGS, f"after deleting everything: {left}")
    website.require(all(after[name] == before[name] for name in SETTINGS), "a setting, user or honeypot was changed")
    website.require("items" in site.send("GET", "/honeypots"), "the session ended")
    report = present.assess.assess(website.COPY, "cowrie-lab")
    website.require(report["overallResult"] == "Passed", f"after deleting everything: {report}")
    website.require(tables()["raw_events"], "nothing is stored any more")


def demo(answers, on_website):
    """Give the demo. Every question is answered with Enter, unless `answers` holds something for the step or the question."""
    shown.clear()

    def answer(question=""):
        print(question, flush=True)
        step = present.STEPS[shown[-1] - 1] if shown else None
        if step and step.title in on_website:
            on_website.pop(step.title)()
        for part in list(answers):
            if part in question or (step and part == step.title and "q = finish" in question):
                return answers.pop(part)
        return ""

    present.input = answer
    before = present.break_in.query(website.PROJECT, "SELECT clock_timestamp();")
    raised, held = [], []
    original = present.clean_up.delete_recorded

    def checked(lab):
        raised.extend(present.alerts_since(before))
        held.append(present.attack_soon())
        return original(lab)

    present.clean_up.delete_recorded = checked
    try:
        started = time.monotonic()
        present.main()
        print(f"\nFinished in {time.monotonic() - started:.0f} s")
    finally:
        present.clean_up.delete_recorded = original
    website.require(not on_website and not answers, f"not reached: {[*on_website, *answers]}")
    return raised or present.alerts_since(before), held


def main():
    global site
    website.require(website.COPY.command("register-lab").returncode == 0, "start the copy with: lab.py up")
    site = website.Site()
    present.LAB, present.SITE = website.COPY, website.URL
    present.webbrowser.open = opened.append
    original = present.show
    present.show = lambda number: (shown.append(number), original(number))
    expected = {*present.break_in.ALERTS, *present.web_attack.ALERTS}
    complete = lambda raised: {rule for rule, _ in raised} == expected and len(raised) == len(expected)

    # What was there before has to stay: an assessment and a visitor.
    website.require(present.assess.assess(website.COPY, "cowrie-lab")["overallResult"] == "Passed", "first assessment")
    visit()
    settled()
    before = tables()

    raised, held = demo(
        {},
        {
            "Can we trust the honeypots?": assessment,
            "Managing honeypots": lambda: honeypot("stop", "remove"),
        },
    )
    website.require(shown == list(range(1, len(present.STEPS) + 1)), f"steps shown: {shown}")
    website.require(complete(raised), f"alerts: {raised}")
    website.require(held and held[0] > 0, "a second attack within 10 minutes was not held back")
    for page in opened:
        with urllib.request.urlopen(
            urllib.request.Request(page, headers={"Accept": "text/html"}), timeout=10
        ) as response:
            website.require(response.status == 200, f"{page} did not open")
    print("\nAfter the first demo:")
    require_unchanged(before, tables())
    website.require(present.attack_soon() == 0, "the next demo would have to wait")

    # Ended early, with the honeypot still running and a visitor in between.
    raised, _ = demo({"The alerts": "q", "Delete what": "n"}, {"The alerts": lambda: (visit(), honeypot())})
    website.require(complete(raised), f"alerts of the second demo: {raised}")
    website.require(tables()["detection_alerts"] != before["detection_alerts"], "the data was deleted without asking")
    clean_up()
    print("After the second demo:")
    require_unchanged(before, tables())
    website.require(not website.COPY.added(), "the demo's honeypot is still there")
    for instance_id in website.FIRST:
        report = present.assess.assess(website.COPY, instance_id)
        website.require(report["overallResult"] == "Passed", f"{instance_id} afterwards: {report}")
    everything(before)
    print(f"DEMO PASS: {len(present.STEPS)} steps, {len(expected)} alerts, twice, and nothing left behind")


if __name__ == "__main__":
    main()
