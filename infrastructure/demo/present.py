"""The demo: a guided tour of the whole project. On Windows, double-click demo.cmd in the repository folder.

  python infrastructure/demo/present.py

It starts the laboratory and opens the website, then leads through STEPS. Each step opens its page and shows what to click and what to
say; one step sends the attacks. Meanwhile it carries out what is requested on the website, like assess.py --watch: assessments, and
starting, stopping, creating and removing honeypots. Nothing is attacked or stopped unless you choose it. After the last step it deletes
what the demo stored, so that the next one starts without it. See docs/demo.md.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import threading
import time
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infrastructure" / "assurance"))
import assess  # noqa: E402
import break_in  # noqa: E402
import clean_up  # noqa: E402
import web_attack  # noqa: E402

manage = assess.manage

SITE = "http://127.0.0.1:3100"
LAB = assess.Lab()
ERRORS = clean_up.ERRORS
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
# One assessment or change to a honeypot at a time, whether it was requested on the website or here.
ASSESSING = threading.Lock()
# Later activity within this time belongs to the alerts of the previous attack.
WINDOW_SECONDS = 605
ATTACKS = {
    "cowrie": ("Someone breaks in to the fake Linux server", break_in),
    "opencanary": ("Someone attacks the login page of the fake website", web_attack),
}


@dataclass(frozen=True)
class Step:
    title: str
    click: tuple
    say: tuple
    page: str = ""
    action: str = ""


STEPS = (
    Step(
        "The idea",
        ("Overview: point at the two honeypots. The numbers are still empty. The attacks of the next step fill them.",),
        (
            "A honeypot is a fake server. Nobody has a reason to use it, so whoever connects is suspicious.",
            "We run two different ones: Cowrie pretends to be a Linux server, OpenCanary a website and file server.",
            "The project answers two questions: what did the attackers do, and can we trust what the honeypots recorded?",
        ),
        page="/",
    ),
    Step(
        "Two live attacks",
        ("Stay in this window and press Enter. Both attacks run here and the alerts appear below them.",),
        (
            "First someone guesses a password, gets in, looks around, fetches a program and hides the traces.",
            "Then a scanning tool attacks the website's login page.",
            "Everything is simulated: nothing is downloaded or run, and the honeypots are cut off from every other network.",
            "Each event goes from the honeypot through a collector, a queue and a worker into the database, within seconds.",
        ),
        action="attacks",
    ),
    Step(
        "The alerts",
        (
            "Overview: the numbers, the chart and the busiest sources now show the attacks. Then select 'Alerts'.",
            "Open 'Login accepted after failures'. Point at 'What was observed' and 'What this may mean'.",
            "Under 'Evidence events', select 'View', then 'Show original record'.",
        ),
        (
            "Facts and interpretation are kept apart, and every alert is linked to the exact events that raised it.",
            "Passwords are masked. The original record is kept unchanged, and every look at it is logged.",
        ),
        page="/",
    ),
    Step(
        "The attacker",
        (
            "At the bottom of the alert, select 'Summary of this source IP'.",
            "Select 'See all its events', then 'Timeline' and 'Oldest first'.",
            "Select 'Export CSV', then 'Download CSV', to save exactly these events.",
        ),
        (
            "This turns single log lines into the story of one attacker, in the order in which it happened.",
            "Two different honeypots write different logs. We bring them into one format, so that they can be searched together.",
        ),
    ),
    Step(
        "The rule engine",
        (
            "Point at the categories and at a rule's switch.",
            "Open 'Download command': its limits, how it works, and the history of its settings.",
        ),
        (
            "Every event is compared with 30 rules in five categories. Each rule can be switched on or off and adjusted.",
            "It is not machine learning: every alert can be explained. Older alerts keep the settings that raised them.",
        ),
        page="/alerts/settings",
    ),
    Step(
        "Can we trust the honeypots?",
        (
            "Assurance: select 'Request assessment' for Cowrie. It takes about a minute.",
            "Select 'Full report'. Point at the checks and at the evidence of one of them.",
            "If there is time, request a second one: 'Compare with previous' then shows what changed.",
        ),
        (
            "This is the second half of the project. 15 checks show whether a honeypot works, is isolated, is locked down and really records.",
            "One check sends a marked test event and follows it through every part of the system to the database.",
            "Another compares the honeypot's own log with the database, to find lost or repeated events.",
            "Test events are labelled, so they never count as attacks. What could not be checked is never shown as passed.",
        ),
        page="/assurance",
    ),
    Step(
        "Managing honeypots",
        (
            "Select 'New honeypot', choose 'Web server', enter a name and select 'Create honeypot'. It takes about 40 seconds.",
            "When it runs, select 'Stop', then 'Remove'. It moves to 'Removed honeypots'.",
        ),
        (
            "New honeypots come from ready-made templates, each in its own closed network with the same limits.",
            "The website only asks. A separate program on this computer checks the request and carries it out, so the website never controls Docker.",
            "A honeypot is removed only after all its events have arrived, and its events stay.",
        ),
        page="/honeypots",
    ),
    Step(
        "The report",
        (
            "Choose 'Last 24 hours', then 'Print or save as PDF'.",
            "Point at the alerts by rule and at the state of the honeypots.",
        ),
        ("One document for a period: what happened, and how far the data can be trusted.",),
        page="/report",
    ),
    Step(
        "Keeping data, and the results",
        (
            "Settings: point at 'Automatic deletion of old events'. Do not change it.",
            "Take the questions now. When you finish, this window deletes what the demo stored: the alerts, their events, the assessment and "
            "the honeypot.",
        ),
        (
            "Old events can be deleted automatically. Alerts and the events that support them always stay.",
            "Tested: 3,000 events in 5 minutes, all stored within 2 seconds. With 10,000 events, every page answered within 3 seconds.",
            "We stopped the queue, the database, the backend and the worker in turn: no event was lost or stored twice.",
            "Next: experiments, and honeypots that run on other computers.",
        ),
        page="/settings",
    ),
)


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


def carry_out_requests(finished, demo):
    """Do what is requested on the website until finished is set. Something that has begun is completed first."""
    available = True
    while not finished.is_set():
        try:
            clean_up.extend(LAB, demo)
            with ASSESSING:
                assess.carry_out(LAB, 6)
            available = True
        except ERRORS:
            if available:
                print("Requests from the website cannot be read or carried out; trying again.", flush=True)
            available = False
        finished.wait(assess.WATCH_SECONDS)
    clean_up.extend(LAB, demo)


def attack_soon():
    """Seconds until a new attack raises new alerts."""
    seconds = break_in.query(
        LAB.project,
        f"SELECT COALESCE(ceil({WINDOW_SECONDS} - extract(epoch FROM clock_timestamp() - max(occurred_at))), 0)::int "
        "FROM hia.normalized_events WHERE original_event_type IN ('cowrie.command.input', '3001');",
    )
    return max(0, int(seconds))


def alerts_since(moment):
    rows = break_in.query(
        LAB.project,
        f"SELECT rule_key || ' ' || severity FROM hia.detection_alerts WHERE detected_at >= '{moment}' ORDER BY detected_at, rule_key;",
    )
    return [row.split() for row in rows.splitlines()]


def attack(service):
    """Send one attack and show its alerts as they appear. Whether all of them did."""
    title, script = ATTACKS[service]
    print(f"\n  {title}\n", flush=True)
    # An assessment that started now could label the attack as a test.
    with ASSESSING:
        if manage.state(LAB, service) != "running":
            print("This honeypot is stopped. Start it on the website's Honeypots page, then repeat this step.")
            return False
        moment = break_in.query(LAB.project, "SELECT clock_timestamp();")
        if not script.attack(LAB.project):
            print("The attack did not finish. Repeat this step.")
            return False
    print("\n  Alerts raised:", flush=True)
    seen, deadline = [], time.monotonic() + 40
    while time.monotonic() < deadline and set(script.ALERTS) - set(seen):
        for rule, severity in alerts_since(moment):
            if rule not in seen:
                seen.append(rule)
                print(f"    {severity.upper():<8}{script.ALERTS.get(rule, rule)}", flush=True)
        time.sleep(1)
    if missing := [title for rule, title in script.ALERTS.items() if rule not in seen]:
        print(f"    No alert: {', '.join(missing)}. Is the rule switched off?")
    return not missing


def attacks():
    if wait := attack_soon():
        print(
            f"\nThe last attack was less than 10 minutes ago, so another one would only continue its alerts.\n"
            f"Go on with the alerts that are there, or repeat this step in {wait // 60 + 1} minutes."
        )
        return False
    # Both are always sent, even if a rule for the first one is switched off.
    return all([attack(service) for service in ATTACKS])


def show(number):
    step = STEPS[number - 1]
    print(f"\n{'=' * 78}\n  STEP {number} of {len(STEPS)}   {step.title.upper()}\n{'=' * 78}")
    for heading, lines in (("DO", step.click), ("SAY", step.say)):
        print(f"\n  {heading}")
        for line in lines:
            print(textwrap.fill(line, 78, initial_indent="    - ", subsequent_indent="      "))
    print(flush=True)
    if step.page:
        webbrowser.open(SITE + step.page)


def tour():
    """Whether the last step was finished. The presenter can also end it earlier."""
    number, shown, waiting = 1, None, False
    while number <= len(STEPS):
        if shown != number:
            show(number)
            shown, waiting = number, bool(STEPS[number - 1].action)
        choice = input(
            f"Enter = {'start the attacks' if waiting else 'next step' if number < len(STEPS) else 'finish and delete the data of this demo'}, "
            f"r = repeat this step, 1-{len(STEPS)} = go to a step, q = finish: "
        )
        choice = choice.strip().lower()
        if choice == "q":
            return False
        if choice == "r":
            shown = None
        elif choice.isdecimal() and 1 <= int(choice) <= len(STEPS):
            number, shown = int(choice), None
        elif choice:
            print("Please press Enter, or type r, a step number or q.")
        elif waiting:
            try:
                attacks()
            except ERRORS as error:
                print(f"The attack did not finish ({error}). Repeat this step.")
            waiting = False
        else:
            number += 1
    return True


def forget():
    """Delete what the demo stored."""
    print("\nDeleting what the demo stored ...", flush=True)
    try:
        print(f"Deleted: {clean_up.delete_recorded(LAB)}. Everything else is as it was before the demo.")
    except ERRORS as error:
        print(f"Not deleted ({error}). To try again: python infrastructure/demo/clean_up.py")


def main():
    os.environ["PYTHONUTF8"] = "1"
    print("Honeypot Intelligence & Assurance\n")
    start_docker()
    start()
    if not status():
        raise RuntimeError("Not everything is running. Try again, or see 'Problems' in docs/setup.md.")
    finished = threading.Event()
    runner = threading.Thread(target=carry_out_requests, args=(finished, clean_up.begin(LAB)))
    runner.start()
    completed = stop = False
    try:
        webbrowser.open(SITE)
        print(
            "\nReady. Sign in on the website, and place this window beside the browser.\n"
            "Keep this window open: it also carries out what is requested on the website."
        )
        input("Press Enter to begin: ")
        completed = tour()
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        finished.set()
        if runner.is_alive():
            print("Finishing ...", flush=True)
        runner.join()
    try:
        if completed or input("Delete what this demo stored? [Y/n] ").strip().lower() != "n":
            forget()
        else:
            print("Kept. The next demo that is finished deletes it too, or: python infrastructure/demo/clean_up.py")
        stop = input("Stop the laboratory too? [y/N] ").strip().lower() == "y"
    except (EOFError, KeyboardInterrupt):
        pass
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
