"""Present the project without typing commands. On Windows, double-click demo.cmd in the repository folder.

  python infrastructure/demo/present.py

It starts the laboratory, opens the website and carries out what is requested there, like assess.py --watch: assessments, and starting,
stopping, creating and removing honeypots. A honeypot that was stopped on the website stays stopped.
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

manage = assess.manage

SITE = "http://127.0.0.1:3100"
LAB = assess.Lab()
ERRORS = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
# In the order in which an event passes through them.
PARTS = {
    "cowrie": "Cowrie honeypot, a fake SSH server",
    "opencanary": "OpenCanary honeypot, a fake web and FTP server",
    "fluent-bit-ingestion": "Collector that sends Cowrie's events",
    "fluent-bit-opencanary-ingestion": "Collector that sends OpenCanary's events",
    "backend-ingestion": "Backend that receives the events",
    "rabbitmq": "Queue that keeps events until they are stored",
    "raw-event-worker": "Worker that stores events and raises alerts",
    "postgres": "Database with all events and results",
    "web-api": "Website",
}
AREAS = {
    "health": "Does the honeypot work?",
    "network": "Is it isolated?",
    "configuration": "Is it locked down?",
    "pipeline": "Are its events collected?",
}
# One assessment or change to a honeypot at a time, whether it was requested on the website or here.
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
     Lists the parts of the system, then tests each running honeypot with 15 checks.
     Follows a real test event from the honeypot to the database and times it.
  4  Open the website
     Opens it in the browser again, for example after closing the tab.
  5  Finish
     Stops carrying out requests from the website, then asks whether to stop the laboratory.
"""


def run(*command, timeout=300):
    return subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
    )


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


def bring_up(title, services):
    print(f"{title} ... ", end="", flush=True)
    try:
        LAB.compose("up", "-d", "--no-deps", "--no-build", "--wait", *services)
    except RuntimeError:
        print("failed")
        raise
    print("ready")


def start():
    """In this order, because the database knows which honeypots should run, and so that the collectors start when everything they need is ready."""
    bring_up("Database and queue", ["postgres", "rabbitmq"])
    wanted, _ = manage.wanted(LAB)
    honeypots = [honeypot for honeypot, _ in LAB.everything().values() if honeypot in wanted]
    bring_up("Backend, website and honeypots", ["backend-ingestion", "raw-event-worker", "web-api", *honeypots])
    if collectors := [service for service in wanted if service not in honeypots]:
        bring_up("Collectors", collectors)


def status():
    running = LAB.compose("ps", "--status", "running", "--services").decode().split()
    wanted, idle = manage.wanted(LAB)
    parts = dict(PARTS)
    names = {honeypot["instanceId"]: honeypot["name"] for honeypot in manage.command(LAB, "list")}
    for instance_id in LAB.added():
        honeypot, collector = LAB.services(instance_id)
        parts.update(
            {
                honeypot: f"Honeypot '{names.get(instance_id, instance_id)}', added on the website",
                collector: f"Collector that sends the events of '{names.get(instance_id, instance_id)}'",
            }
        )
    services = [service for service in parts if service not in idle]
    missing = [service for service in services if service not in running]
    try:
        with urllib.request.urlopen(
            urllib.request.Request(SITE, headers={"Accept": "text/html"}), timeout=10
        ) as response:
            website = response.status == 200
    except OSError:
        website = False
    print()
    for service, part in parts.items():
        print(f"  {'NOT RUNNING' if service in missing else 'running' if service in running else 'stopped':<13}{part}")
    print(f"\nServices: {len(services) - len(missing)} of {len(services)} running")
    if idle:
        print("The stopped ones were stopped or removed on the website.")
    print(f"Website:  {'ready' if website else 'not available'} at {SITE}", flush=True)
    if missing or not website:
        print("Finish and start this program again: it starts whatever is missing.")
    return website and not missing


def carry_out_requests(finished):
    """Do what is requested on the website until finished is set. Something that has begun is completed first."""
    available = True
    while not finished.is_set():
        try:
            with ASSESSING:
                assess.carry_out(LAB, 6)
            available = True
        except ERRORS:
            if available:
                print("Requests from the website cannot be read or carried out; trying again.", flush=True)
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
            print(
                f"    Ready to view {event['normalizedAfterMs'] / 1000:.1f} seconds after it was sent. Stored copies: {event['storedCopies']}"
            )
    gaps = checks.get("pipeline.collection-gaps", {}).get("evidence", {})
    if gaps.get("loggedEvents") is not None:
        print("\n  The honeypot's own log compared with the database, last 6 hours")
        print(
            f"    Events in the log: {gaps['loggedEvents']}, found in the database: {gaps['matchedEvents']}, "
            f"possibly missing: {gaps['possiblyMissing']}, stored twice: {gaps['duplicates']}"
        )
    passed = sum(check["status"] == "Passed" for check in checks.values())
    print(
        f"\n  Result: {report['overallResult'] or report['state']}, {passed} of {len(checks)} checks passed", flush=True
    )


def live_tests():
    print("The parts of the system")
    if not status():
        return
    wanted, _ = manage.wanted(LAB)
    honeypots = [
        (instance_id, honeypot) for instance_id, (honeypot, _) in LAB.everything().items() if honeypot in wanted
    ]
    for number, (instance_id, service) in enumerate(honeypots, 1):
        print(
            f"\n{'=' * 70}\nTest {number} of {len(honeypots)}: {PARTS.get(service, instance_id)}\nTesting, about 30 seconds ...",
            flush=True,
        )
        try:
            with ASSESSING:
                report = assess.assess(LAB, instance_id)
        except ERRORS as error:
            print(f"The test did not finish: {error if isinstance(error, RuntimeError) else type(error).__name__}")
            continue
        show(report)
    print(
        "\nThe full reports are on the website under Assurance. The test events are labelled, so they do not count as attacks."
    )


def attack(script, expected):
    """Returns when the attack ended, or None if it failed."""
    # An assessment that started now could label the attack as a test.
    with ASSESSING:
        if manage.state(LAB, "cowrie") != "running":
            print(
                "The attack needs the Cowrie laboratory honeypot, which is stopped. Start it on the website's Honeypots page."
            )
            return None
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
        print(
            "\nReady. Sign in on the website. What is requested there, such as assessments, is carried out while this window is open."
        )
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
        LAB.compose("stop", "--timeout", "30")
    print("The laboratory is stopped." if stop else "The laboratory is still running.")


if __name__ == "__main__":
    try:
        main()
    except ERRORS as error:
        print(f"\n{error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
