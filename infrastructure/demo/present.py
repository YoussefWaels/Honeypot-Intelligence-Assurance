"""Present the project without typing commands. On Windows, double-click demo.cmd in the repository folder.

  python infrastructure/demo/present.py

It starts the laboratory, opens the website and carries out the assessments requested there, like assess.py --watch.
The menu can send the demo attack. Nothing is attacked or stopped unless you choose it. See docs/demo.md.
"""
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infrastructure" / "assurance"))
import assess  # noqa: E402

SITE = "http://127.0.0.1:3100"
COMPOSE = ["docker", "compose", "-f", "infrastructure/compose.yaml", "-f", "infrastructure/compose.dual.yaml", "--profile", "*"]
# In this order, so that the collectors start when everything they need is ready.
GROUPS = [("Database and queue", ["postgres", "rabbitmq"]),
          ("Backend, website and honeypots", ["backend-ingestion", "raw-event-worker", "web-api", "cowrie", "opencanary"]),
          ("Collectors", ["fluent-bit-ingestion", "fluent-bit-opencanary-ingestion"])]
SERVICES = [service for _, group in GROUPS for service in group]
ERRORS = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
# In the order in which an event passes through them.
PARTS = {"cowrie": "Cowrie honeypot, a fake SSH server", "opencanary": "OpenCanary honeypot, a fake web and FTP server",
         "fluent-bit-ingestion": "Collector that sends Cowrie's events", "fluent-bit-opencanary-ingestion": "Collector that sends OpenCanary's events",
         "backend-ingestion": "Backend that receives the events", "rabbitmq": "Queue that keeps events until they are stored",
         "raw-event-worker": "Worker that stores events and raises alerts", "postgres": "Database with all events and results",
         "web-api": "Website"}
AREAS = {"health": "Does the honeypot work?", "network": "Is it isolated?", "configuration": "Is it locked down?", "pipeline": "Are its events collected?"}
# One assessment at a time, whether it was requested on the website or here.
ASSESSING = threading.Lock()
MENU = """
  1  Send the password attack
     Sends 6 failed SSH logins to Cowrie, like an attacker guessing passwords.
     Then open Alerts on the website: a new alert appears. It is stored for good.
  2  Send the break-in attack
     Guesses passwords, gets in and sends commands, like an attacker who succeeds.
     Different rules raise 7 alerts, 4 of them with high severity.
     Cowrie only simulates a system, so nothing is really downloaded or run.
  3  Run the live tests, about 1 minute
     Lists the parts of the system, then tests both honeypots with 15 checks each.
     Follows a real test event from the honeypot to the database and times it.
  4  Open the website
     Opens it in the browser again, for example after closing the tab.
  5  Finish
     Stops carrying out assessments, then asks whether to stop the laboratory.
"""


def run(*command, timeout=300):
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def docker_ready():
    try:
        return run("docker", "info", timeout=30).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def start_docker():
    if docker_ready():
        return
    print("Starting Docker Desktop. This can take a few minutes ...", flush=True)
    try:
        run("docker", "desktop", "start", timeout=240)
    except subprocess.TimeoutExpired:
        pass
    if not docker_ready():
        raise RuntimeError("Docker is not running. Open Docker Desktop, wait until it is ready, then try again.")


def start():
    for title, services in GROUPS:
        print(f"{title} ... ", end="", flush=True)
        result = run(*COMPOSE, "up", "-d", "--no-deps", "--no-build", "--wait", *services)
        if result.returncode:
            print("failed")
            raise RuntimeError(result.stderr.strip()[-600:] or "Docker Compose failed.")
        print("ready")


def status():
    running = run(*COMPOSE, "ps", "--status", "running", "--services").stdout.split()
    missing = [service for service in SERVICES if service not in running]
    try:
        with urllib.request.urlopen(urllib.request.Request(SITE, headers={"Accept": "text/html"}), timeout=10) as response:
            website = response.status == 200
    except OSError:
        website = False
    print()
    for service, part in PARTS.items():
        print(f"  {'NOT RUNNING' if service in missing else 'running':<13}{part}")
    print(f"\nServices: {len(SERVICES) - len(missing)} of {len(SERVICES)} running")
    print(f"Website:  {'ready' if website else 'not available'} at {SITE}", flush=True)
    if missing or not website:
        print("Finish and start this program again: it starts whatever is missing.")
    return website and not missing


def carry_out_requests(finished):
    """Look for assessments requested on the website until finished is set. One that has begun is completed first."""
    lab, available = assess.Lab(), True
    while not finished.is_set():
        try:
            with ASSESSING:
                assess.process_requests(lab, 6)
            available = True
        except ERRORS:
            if available:
                print("Assessment requests cannot be read; trying again.", flush=True)
            available = False
        finished.wait(assess.WATCH_SECONDS)


def show(report):
    """Print the checks of one honeypot, and what the last two of them measured."""
    checks = {check["checkId"]: check for check in report["checks"]}
    for area, title in AREAS.items():
        print(f"\n  {title}")
        for check in checks.values():
            if check["category"] == area:
                print(f"    {check['status'].upper():<13}{check['explanation']}")
                for finding in check["findings"]:
                    print(f"{'':17}{finding}")
    event = checks.get("pipeline.event-collection", {}).get("evidence", {})
    if event.get("steps"):
        print("\n  The journey of the test event")
        for step in event["steps"]:
            print(f"    {step}")
        if event.get("normalizedAfterMs") is not None:
            print(f"    Ready to view {event['normalizedAfterMs'] / 1000:.1f} seconds after it was sent. Stored copies: {event['storedCopies']}")
    gaps = checks.get("pipeline.collection-gaps", {}).get("evidence", {})
    if gaps.get("loggedEvents") is not None:
        print("\n  The honeypot's own log compared with the database, last 6 hours")
        print(f"    Events in the log: {gaps['loggedEvents']}, found in the database: {gaps['matchedEvents']}, "
              f"possibly missing: {gaps['possiblyMissing']}, stored twice: {gaps['duplicates']}")
    passed = sum(check["status"] == "Passed" for check in checks.values())
    print(f"\n  Result: {report['overallResult'] or report['state']}, {passed} of {len(checks)} checks passed", flush=True)


def live_tests():
    print("The parts of the system")
    if not status():
        return
    lab = assess.Lab()
    for number, instance_id in enumerate(lab.honeypots, 1):
        print(f"\n{'=' * 70}\nTest {number} of {len(lab.honeypots)}: {PARTS[lab.honeypots[instance_id][0]]}\nTesting, about 30 seconds ...", flush=True)
        try:
            with ASSESSING:
                report = assess.assess(lab, instance_id)
        except ERRORS as error:
            print(f"The test did not finish: {error if isinstance(error, RuntimeError) else type(error).__name__}")
            continue
        show(report)
    print("\nThe full reports are on the website under Assurance. The test events are labelled, so they do not count as attacks.")


def attack(script, expected):
    """Returns when the attack ended, or None if it failed."""
    # An assessment that started now could label the attack as a test.
    with ASSESSING:
        result = subprocess.run([sys.executable, str(ROOT / "infrastructure" / "demo" / script)], cwd=ROOT)
    if result.returncode:
        print("The attack did not finish. Finish and start this program again.")
        return None
    print(f"\nNow open Alerts on the website and select Refresh. {expected} within seconds.")
    return time.monotonic()


def waiting(last, seconds):
    """Activity that continues within the time window of a rule belongs to the alert from before."""
    wait = 0 if last is None else round(seconds - (time.monotonic() - last))
    if wait > 0:
        print(f"Wait {wait} more seconds. Otherwise the attack belongs to the previous alerts.")
    return wait > 0


def menu():
    # The rule for failed logins has a window of 1 minute, those for a break-in 10 minutes.
    last = broken_in = None
    while True:
        print(MENU)
        choice = input("Choose 1, 2, 3, 4 or 5: ").strip()
        if choice == "1":
            if not waiting(last, 65):
                last = attack("failed_logins.py", "A new alert appears") or last
        elif choice == "2":
            if not waiting(last, 65) and not waiting(broken_in, 605):
                ended = attack("break_in.py", "7 new alerts appear")
                last, broken_in = ended or last, ended or broken_in
        elif choice == "3":
            live_tests()
        elif choice == "4":
            webbrowser.open(SITE)
        elif choice == "5":
            return


def main():
    os.environ["PYTHONUTF8"] = "1"
    print("Honeypot Intelligence & Assurance\n")
    start_docker()
    start()
    if not status():
        raise RuntimeError("Not everything is running. Try again, or see 'Problems' in docs/setup.md.")
    finished = threading.Event()
    runner = threading.Thread(target=carry_out_requests, args=(finished,))
    runner.start()
    try:
        webbrowser.open(SITE)
        print("\nReady. Sign in on the website. Assessments requested there are carried out while this window is open.")
        menu()
        stop = input("Stop the laboratory too? All data is kept. [y/N] ").strip().lower() == "y"
    except (EOFError, KeyboardInterrupt):
        stop = False
    finally:
        finished.set()
        if runner.is_alive():
            print("Finishing ...", flush=True)
        runner.join()
    if stop:
        print("Stopping the laboratory ...", flush=True)
        if run(*COMPOSE, "stop", "--timeout", "30").returncode:
            raise RuntimeError("The laboratory could not be stopped.")
    print("The laboratory is stopped." if stop else "The laboratory is still running.")


if __name__ == "__main__":
    try:
        main()
    except ERRORS as error:
        print(f"\n{error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
