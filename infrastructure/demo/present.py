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
MENU = """
  1  Send the demo attack
     Sends 6 failed SSH logins to Cowrie, like an attacker guessing passwords.
     Then open Alerts on the website: a new alert appears. It is stored for good.
  2  Check that everything runs
     Lists the 9 parts of the system and whether each one runs. Changes nothing.
  3  Open the website
     Opens it in the browser again, for example after closing the tab.
  4  Finish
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
            assess.process_requests(lab, 6)
            available = True
        except ERRORS:
            if available:
                print("Assessment requests cannot be read; trying again.", flush=True)
            available = False
        finished.wait(assess.WATCH_SECONDS)


def attack():
    """Returns when the attack ended, or None if it failed."""
    if subprocess.run([sys.executable, str(ROOT / "infrastructure" / "demo" / "failed_logins.py")], cwd=ROOT).returncode:
        print("The attack did not finish. Choose 2 to see what is not running.")
        return None
    print("\nNow open Alerts on the website and select Refresh. A new alert appears within seconds.")
    return time.monotonic()


def menu():
    last = None
    while True:
        print(MENU)
        choice = input("Choose 1, 2, 3 or 4: ").strip()
        if choice == "1":
            # The rule counts logins that continue within its window as the same attack.
            wait = 0 if last is None else round(65 - (time.monotonic() - last))
            if wait > 0:
                print(f"Wait {wait} more seconds. Otherwise the logins belong to the previous alert.")
            else:
                last = attack() or last
        elif choice == "2":
            status()
        elif choice == "3":
            webbrowser.open(SITE)
        elif choice == "4":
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
