"""Run the whole demo without a person, on the disposable copy of lab.py. It never contacts the live laboratory.

  python infrastructure/validation/lab.py up
  python infrastructure/validation/rehearse_demo.py
  python infrastructure/validation/lab.py down

It goes through every step of infrastructure/demo/present.py, sends both attacks, and requests on the website what the presenter would.
Run it on a new copy: attacks within 10 minutes of each other belong to the same alerts.
"""

from pathlib import Path
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "infrastructure" / part) for part in ("demo", "assurance", "validation")]
import manage_honeypots as website  # noqa: E402
import present  # noqa: E402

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


def honeypot():
    """Create, stop and remove one, carried out by the demo's own runner."""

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
    for action in ("stop", "remove"):
        finished(site.send("POST", f"/honeypots/{created}/operations", {"action": action}))


ON_WEBSITE = {"Can we trust the honeypots?": assessment, "Managing honeypots": honeypot}


def answer(question=""):
    """Presses Enter at every question, after doing what the step asks for on the website."""
    print(question, flush=True)
    step = present.STEPS[shown[-1] - 1] if shown else None
    if step and step.title in ON_WEBSITE:
        ON_WEBSITE.pop(step.title)()
    return ""


def main():
    global site
    website.require(website.COPY.command("register-lab").returncode == 0, "start the copy with: lab.py up")
    site = website.Site()
    present.LAB, present.SITE = website.COPY, website.URL
    present.webbrowser.open = opened.append
    present.input = answer
    original = present.show
    present.show = lambda number: (shown.append(number), original(number))
    before = present.break_in.query(website.PROJECT, "SELECT clock_timestamp();")
    started = time.monotonic()
    present.main()
    print(f"\nFinished in {time.monotonic() - started:.0f} s")
    website.require(shown == list(range(1, len(present.STEPS) + 1)), f"steps shown: {shown}")
    website.require(not ON_WEBSITE, "a step of the website was not reached")
    expected = {*present.break_in.ALERTS, *present.web_attack.ALERTS}
    raised = present.alerts_since(before)
    website.require(
        {rule for rule, _ in raised} == expected and len(raised) == len(expected),
        f"alerts: {raised}",
    )
    for page in opened:
        with urllib.request.urlopen(
            urllib.request.Request(page, headers={"Accept": "text/html"}), timeout=10
        ) as response:
            website.require(response.status == 200, f"{page} did not open")
    website.require(present.attack_soon() > 0, "a second attack within 10 minutes was not held back")
    print(f"DEMO PASS: {len(shown)} steps, {len(raised)} alerts from {len(expected)} rules, both honeypots")


if __name__ == "__main__":
    main()
