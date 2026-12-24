"""Validate performance, recovery and isolation on a disposable copy of the whole pipeline.

  python infrastructure/validation/lab.py up          build nothing; create new synthetic credentials and start every service
  python infrastructure/validation/lab.py load        NFR-PERF-01: 10 events per second for 5 minutes
  python infrastructure/validation/lab.py outage SERVICE [--seconds 30]    NFR-REL-02: stop and restart one service while events arrive
  python infrastructure/validation/lab.py honeypots   NFR-REL-01: stop each honeypot in turn
  python infrastructure/validation/lab.py bad-events  DC-FR-07
  python infrastructure/validation/lab.py resend      DC-FR-08: make both collectors read and send their whole logs again
  python infrastructure/validation/lab.py isolation   NFR-SEC-02
  python infrastructure/validation/lab.py down        remove its containers, networks, volumes and credentials

It uses the laboratory's Compose files and limits with project name hia-validation, new volumes and networks, and images tagged
`validation`. It never uses the operational project, its credentials or its volumes. See docs/validation.md.
"""

import argparse
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PROJECT, URL = "hia-validation", "http://127.0.0.1:3198"
WORK = Path(tempfile.gettempdir()).resolve() / PROJECT
LAB = WORK / "infrastructure"
CLIENT = "cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284"
BACKEND = "hia-backend:validation"
COMPOSE = [
    "docker",
    "compose",
    "-p",
    PROJECT,
    "-f",
    str(LAB / "compose.yaml"),
    "-f",
    str(LAB / "compose.dual.yaml"),
    "-f",
    str(LAB / "validation/compose.override.yaml"),
    "--profile",
    "*",
]
SERVICES = [
    "postgres",
    "rabbitmq",
    "backend-ingestion",
    "raw-event-worker",
    "web-api",
    "cowrie",
    "opencanary",
    "fluent-bit-ingestion",
    "fluent-bit-opencanary-ingestion",
]
PYTHON = {"cowrie": "/cowrie/cowrie-env/bin/python3", "opencanary": "/opencanary/.venv/bin/python"}


def run(*command, data=None, timeout=300, check=True):
    result = subprocess.run(
        command, input=data, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
    )
    if check and result.returncode:
        raise SystemExit(f"Failed: {' '.join(command[:9])}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout.strip()


def compose(*arguments, **options):
    return run(*COMPOSE, *arguments, **options)


def name(service):
    return f"{PROJECT}-{service}-1"


def docker_names(kind, part):
    """The copy's containers, volumes or networks whose name contains `part`."""
    listing = ["ps", "-a", "--format", "{{.Names}}"] if kind == "ps" else [kind, "ls", "--format", "{{.Name}}"]
    return [
        found
        for found in run("docker", *listing, "--filter", f"label=com.docker.compose.project={PROJECT}").split()
        if part in found
    ]


def sql(query):
    return json.loads(
        run(
            "docker",
            "exec",
            "-i",
            name("postgres"),
            "psql",
            "-U",
            "hia_admin",
            "-d",
            "hia",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            data=f"SELECT row_to_json(x) FROM ({query}) x;",
        )
    )


def up():
    if WORK.exists():
        raise SystemExit("The validation copy exists already. Remove it with: lab.py down")
    shutil.copytree(
        ROOT / "infrastructure",
        LAB,
        ignore=shutil.ignore_patterns("secrets", "runtime", "logs", "state", "buffer", "instances", "__pycache__"),
    )
    for script in (
        "postgres/generate_secrets",
        "postgres/generate_app_secret",
        "postgres/generate_web_secret",
        "rabbitmq/generate_secrets",
        "rabbitmq/generate_consumer",
        "ingestion/generate_secrets",
        "ingestion/generate_opencanary_credentials",
        "ingestion/migrate_collector_timeouts",
    ):
        run(sys.executable, str(LAB / f"{script}.py"))
    compose("up", "-d", "--no-deps", "--wait", "postgres", "rabbitmq")
    compose("run", "--rm", "--no-deps", "database-migrate")
    compose("up", "-d", "--no-deps", "backend-ingestion", "raw-event-worker", "web-api", "cowrie", "opencanary")
    time.sleep(10)
    compose("up", "-d", "--no-deps", "--wait", *SERVICES)
    password = secrets.token_urlsafe(18)
    (WORK / "web-password").write_text(password)
    script = (
        "import {readFileSync} from 'node:fs';import pg from '/app/node_modules/pg/lib/index.js';import {hashPassword} from '/app/dist/modules/auth/password.js';"
        "import {UserRepository} from '/app/dist/modules/auth/repository.js';let p='';for await(const c of process.stdin)p+=c;"
        "const db=new pg.Pool({host:'postgres',database:'hia',user:'hia_admin',password:readFileSync('/run/postgres/password','utf8').trim()});"
        "if(!await new UserRepository(db).create('validation',await hashPassword(p)))throw new Error('user');await db.end();"
    )
    run(
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        f"{PROJECT}_database_lab",
        "--user",
        "70:70",
        "-v",
        f"{LAB / 'postgres/secrets/password'}:/run/postgres/password:ro",
        BACKEND,
        "node",
        "--input-type=module",
        "-e",
        script,
        data=password,
    )
    print(compose("ps", "--format", "{{.Service}} {{.Status}}"))


def down():
    """Also removes honeypots that were created on the website, which are not in the laboratory's Compose files."""
    owned = lambda *listing: run("docker", *listing, "--filter", f"label=com.docker.compose.project={PROJECT}").split()
    parts = {"container": ("ps", "-aq"), "network": ("network", "ls", "-q"), "volume": ("volume", "ls", "-q")}
    if not WORK.exists() and not any(owned(*listing) for listing in parts.values()):
        raise SystemExit("There is no validation copy")
    if WORK.exists():
        compose("stop", "--timeout", "20")
    for kind, listing in parts.items():
        if found := owned(*listing):
            run("docker", kind, "rm", *(["--force"] if kind != "network" else []), *found)
    shutil.rmtree(WORK, ignore_errors=True)
    left = [kind for kind, listing in parts.items() if owned(*listing)]
    if left or WORK.exists():
        raise SystemExit(f"Not removed completely: {', '.join(left) or WORK}")
    print("Removed the validation copy with all its containers, networks, volumes and credentials")


class Website:
    """Signs in once and samples a common request, like an open page would."""

    def __init__(self):
        self.cookie = ""
        self.samples = []
        self.stopped = threading.Event()

    def ask(self, path, body=None):
        request = urllib.request.Request(
            f"{URL}{path}",
            data=body and json.dumps(body).encode(),
            headers={"Cookie": self.cookie, **({"Content-Type": "application/json"} if body else {})},
        )
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                response.read()
                self.cookie = (response.headers.get("Set-Cookie") or self.cookie).split(";")[0]
                return response.status, time.monotonic() - started
        except urllib.error.HTTPError as error:
            return error.code, time.monotonic() - started
        except OSError:
            return 0, time.monotonic() - started

    def __enter__(self):
        status, _ = self.ask(
            "/api/v1/auth/sign-in", {"username": "validation", "password": (WORK / "web-password").read_text()}
        )
        if status != 200:
            raise SystemExit(f"Sign-in failed: {status}")
        self.thread = threading.Thread(target=self.watch)
        self.thread.start()
        return self

    def watch(self):
        while not self.stopped.wait(1):
            self.samples.append((time.monotonic(), *self.ask("/api/v1/events?limit=25")))

    def __exit__(self, *_):
        self.stopped.set()
        self.thread.join()

    def between(self, start, end):
        chosen = [(status, seconds) for at, status, seconds in self.samples if start <= at < end]
        answers = {}
        for status, _ in chosen:
            answers[status] = answers.get(status, 0) + 1
        return {"answers": answers, "slowestSeconds": round(max((seconds for _, seconds in chosen), default=0), 2)}


def write(identity, rate, seconds):
    return subprocess.Popen(
        [
            "docker",
            "run",
            "--rm",
            "--label",
            f"com.docker.compose.project={PROJECT}",
            "--network",
            "none",
            "--user",
            "0:0",
            "--memory",
            "64m",
            "--cpus",
            "0.25",
            "-v",
            f"{PROJECT}_cowrie_logs:/cowrie-logs",
            "-v",
            f"{PROJECT}_opencanary_logs:/opencanary-logs",
            "-v",
            f"{HERE / 'writer.py'}:/writer.py:ro",
            "--tmpfs",
            "/cowrie/cowrie-git/etc",
            "--tmpfs",
            "/cowrie/cowrie-git/var",
            "--entrypoint",
            PYTHON["cowrie"],
            CLIENT,
            "/writer.py",
            identity,
            str(rate),
            str(seconds),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def stored(identity):
    """`stored` is the moment the worker writes the normalized event, in the transaction that also holds the raw one."""
    return sql(f"""WITH e AS (SELECT (r.raw_event #>> '{{}}')::jsonb AS j, r.received_at, n.analysis_queued_at AS stored FROM hia.raw_events r
        LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id WHERE strpos(r.raw_event #>> '{{}}', '"run": "{identity}"') > 0),
      f AS (SELECT DISTINCT ON (j->>'n') *, extract(epoch FROM stored - received_at) AS delay, extract(epoch FROM stored - (j->>'sentAt')::timestamptz) AS whole FROM e ORDER BY j->>'n', stored)
      SELECT (SELECT count(*) FROM e) AS copies, count(*) AS stored, count(stored) AS normalized, count(*) FILTER (WHERE delay <= 5) AS within5,
        round(percentile_disc(0.5) WITHIN GROUP (ORDER BY delay)::numeric, 3) AS p50, round(percentile_disc(0.95) WITHIN GROUP (ORDER BY delay)::numeric, 3) AS p95, round(max(delay)::numeric, 3) AS max,
        round(percentile_disc(0.5) WITHIN GROUP (ORDER BY whole)::numeric, 3) AS "logToStoredP50", round(percentile_disc(0.95) WITHIN GROUP (ORDER BY whole)::numeric, 3) AS "logToStoredP95", round(max(whole)::numeric, 3) AS "logToStoredMax",
        count(*) FILTER (WHERE whole <= 5) AS "logToStoredWithin5" FROM f""")


def missing(identity, sent):
    found = sql(f"""SELECT coalesce(json_agg(n ORDER BY n), '[]') AS missing FROM generate_series(0, {sent - 1}) n WHERE NOT EXISTS (SELECT 1 FROM hia.raw_events r
      WHERE strpos(r.raw_event #>> '{{}}', '"run": "{identity}", "n": ' || n || ',') > 0)""")["missing"]
    return {"count": len(found), "first": found[0] if found else None, "last": found[-1] if found else None}


def settle(identity, sent, limit=150):
    """Wait until everything arrived, or nothing more has for 40 seconds."""
    deadline, last, changed = time.monotonic() + limit, -1, time.monotonic()
    while time.monotonic() < deadline:
        count = sql(
            f"SELECT count(*) AS n FROM hia.raw_events WHERE strpos(raw_event #>> '{{}}', '\"run\": \"{identity}\"') > 0"
        )["n"]
        if count != last:
            last, changed = count, time.monotonic()
        if count >= sent or time.monotonic() - changed > 40:
            return
        time.sleep(2)


def report(identity, sent, website=None):
    result = {"sent": sent, **stored(identity)}
    result.update(
        missing=missing(identity, sent),
        duplicates=result.pop("copies") - result["stored"],
        within5Percent=round(100 * result["within5"] / sent, 2),
    )
    return result


def load(seconds, rate=10):
    identity = f"load-{secrets.token_hex(4)}"
    with Website() as website:
        writer, start = write(identity, rate, seconds), time.monotonic()
        output, errors = writer.communicate(timeout=seconds + 120)
        if writer.returncode:
            raise SystemExit(errors)
        written, end = json.loads(output), time.monotonic()
        settle(identity, written["sent"])
    result = {
        **report(identity, written["sent"]),
        "writerSeconds": written["seconds"],
        "website": website.between(start, end),
        "quarantined": sql("SELECT count(*) AS n FROM hia.quarantined_messages")["n"],
    }
    print(json.dumps(result, indent=1))
    passed = result["within5Percent"] >= 95
    print("NFR-PERF-01", "PASS" if passed else "FAIL")
    return 0 if passed else 1


def outage(service, seconds, rate=4):
    identity = f"{service}-{secrets.token_hex(4)}"
    with Website() as website:
        # Events must still arrive when the service works again; RabbitMQ alone needs about 30 seconds to start.
        writer, begun = write(identity, rate, seconds + 70), time.monotonic()
        time.sleep(12)
        compose("stop", service)
        stopped = time.monotonic()
        time.sleep(seconds)
        restarted = time.monotonic()
        compose("start", service)
        started, recovered = time.monotonic(), None
        while time.monotonic() - started < 120 and recovered is None:
            time.sleep(1)
            try:
                newest = sql(
                    f"SELECT coalesce(extract(epoch FROM clock_timestamp() - max((raw_event #>> '{{}}')::jsonb->>'sentAt')::timestamptz), 999) AS age FROM hia.raw_events WHERE strpos(raw_event #>> '{{}}', '\"run\": \"{identity}\"') > 0"
                )
                recovered = time.monotonic() if newest["age"] < 6 else None
            except (SystemExit, ValueError):
                continue
            if writer.poll() is not None:
                break
        output, errors = writer.communicate(timeout=300)
        if writer.returncode:
            raise SystemExit(errors)
        sent = json.loads(output)["sent"]
        settle(identity, sent)
        time.sleep(3)
        finished = time.monotonic()
    result = {
        "service": service,
        "outageSeconds": round(restarted - stopped),
        "newEventsStoredAgainAfterSeconds": recovered and round(recovered - restarted, 1),
        **report(identity, sent),
        "website": {
            "before": website.between(begun, stopped - 1),
            "during": website.between(stopped, restarted),
            "last15Seconds": website.between(finished - 15, finished),
        },
    }
    print(json.dumps(result, indent=1))
    return 0


def visit(service, marker):
    """One real connection from a client on the honeypot's own network."""
    port, action = {
        "cowrie": (2222, "s.recv(64)"),
        "opencanary": (
            8080,
            f"s.sendall(b'GET /index.html HTTP/1.0\\r\\nUser-Agent: {marker}\\r\\n\\r\\n');s.recv(64)",
        ),
    }[service]
    return (
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                f"{PROJECT}_{service}_lab",
                "--memory",
                "64m",
                "--entrypoint",
                PYTHON["cowrie"],
                CLIENT,
                "-c",
                f"import socket;s=socket.create_connection(('{service}',{port}),5);{action};s.close()",
            ],
            capture_output=True,
        ).returncode
        == 0
    )


def honeypots():
    failed = False
    with Website() as website:
        for service, other in (("cowrie", "opencanary"), ("opencanary", "cowrie")):
            count = lambda source: sql(f"SELECT count(*) AS n FROM hia.raw_events WHERE source_id = '{source}-lab'")[
                "n"
            ]
            compose("stop", service)
            start, before = time.monotonic(), count(other)
            down_, reached = not visit(service, "x"), all(visit(other, "x") for _ in range(3))
            time.sleep(8)
            gained, end = count(other) - before, time.monotonic()
            compose("start", service)
            before, back = count(service), False
            for _ in range(20):
                time.sleep(2)
                visit(service, "x")
                if count(service) > before:
                    back = True
                    break
            time.sleep(4)
            answers = website.between(start, end)
            print(
                json.dumps(
                    {
                        "stopped": service,
                        "refusedConnections": down_,
                        "otherHoneypotAnswered": reached,
                        "otherHoneypotEventsStored": gained,
                        "website": answers,
                        "eventsStoredAgainAfterRestart": back,
                    }
                )
            )
            failed |= not (down_ and reached and gained >= 3 and set(answers["answers"]) == {200} and back)
    print("NFR-REL-01", "FAIL" if failed else "PASS")
    return int(failed)


def bad_events():
    identity = f"bad-{secrets.token_hex(4)}"
    # Through the log and collector: a line that is not JSON, one the adapter cannot read, then a valid one.
    lines = [
        "{not json",
        json.dumps({"run": identity, "n": 10}),
        json.dumps({"eventid": "cowrie.session.connect", "session": "bad", "run": identity, "n": 11}),
    ]
    run(
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--user",
        "0:0",
        "-v",
        f"{PROJECT}_cowrie_logs:/logs",
        "--entrypoint",
        PYTHON["cowrie"],
        CLIENT,
        "-c",
        "import sys;open('/logs/cowrie.json','a').write(sys.stdin.read())",
        data="\n".join(lines) + "\n",
    )
    before = sql("SELECT count(*) AS n FROM hia.quarantined_messages")["n"]
    script = [
        "-v",
        f"{HERE / 'bad_events.mjs'}:/bad_events.mjs:ro",
        "-v",
        f"{LAB / 'ingestion/secrets/http-output-v4.conf'}:/run/http-output.conf:ro",
        "-v",
        f"{LAB / 'ingestion/secrets/tls-v2/ca.pem'}:/run/ca.pem:ro",
        "-v",
        f"{LAB / 'rabbitmq/secrets/hia-app.password'}:/run/hia-app.password:ro",
    ]
    helper = run(
        "docker",
        "create",
        "--network",
        f"{PROJECT}_ingestion_lab",
        "--user",
        "0:0",
        *script,
        BACKEND,
        "node",
        "/bad_events.mjs",
        identity,
    )
    run("docker", "network", "connect", f"{PROJECT}_messaging_lab", helper)
    answers = json.loads(run("docker", "start", "-a", helper))
    run("docker", "rm", helper)
    time.sleep(8)
    result = {
        "https": answers,
        "stored": sql(f"""SELECT json_agg(json_build_object('n', (r.raw_event #>> '{{}}')::jsonb->'n', 'normalized', n.raw_event_id IS NOT NULL, 'failure', f.raw_event_id IS NOT NULL) ORDER BY ((r.raw_event #>> '{{}}')::jsonb->>'n')::int) AS e
      FROM hia.raw_events r LEFT JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id LEFT JOIN hia.normalization_failures f ON f.raw_event_id = r.publication_id WHERE strpos(r.raw_event #>> '{{}}', '{identity}') > 0""")[
            "e"
        ],
        "newlyQuarantined": sql("SELECT count(*) AS n FROM hia.quarantined_messages")["n"] - before,
    }
    print(json.dumps(result, indent=1))
    kept = {e["n"]: e["normalized"] for e in result["stored"]}
    passed = (
        answers["batch"]["body"]["accepted"] == 3
        and [r["index"] for r in answers["batch"]["body"]["rejected"]] == [1, 2, 3]
        and answers["wrongPassword"] == 401
        and answers["notJson"] == 400
        and answers["emptyBatch"] == 400
        and kept == {1: True, 3: True, 4: False, 5: True, 10: False, 11: True}
        and result["newlyQuarantined"] == 3
    )
    print("DC-FR-07", "PASS" if passed else "FAIL")
    return 0 if passed else 1


# Both collectors' state volumes under /state. A running collector keeps its file locked.
POSITIONS = """
import json, sqlite3, sys
found = {}
for name in ('cowrie', 'opencanary'):
    db = sqlite3.connect(f'/state/{name}/tail.db')
    found[name] = db.execute('SELECT coalesce(sum(offset), 0) FROM in_tail_files').fetchone()[0]
    if sys.argv[1] == 'rewind':
        db.execute('UPDATE in_tail_files SET offset = 0')
        db.commit()
    db.close()
print(json.dumps(found))
"""
COLLECTORS = {"cowrie": "fluent-bit-ingestion", "opencanary": "fluent-bit-opencanary-ingestion"}


def positions(action):
    return json.loads(
        run(
            *("docker", "run", "--rm", "-i", "--network", "none", "--user", "65532:65532"),
            *("-v", f"{PROJECT}_fluent_bit_ingest_state:/state/cowrie"),
            *("-v", f"{PROJECT}_fluent_bit_opencanary_ingest_state:/state/opencanary"),
            *("--entrypoint", PYTHON["cowrie"], CLIENT, "-", action),
            data=POSITIONS,
        )
    )


def resend():
    """Without recognizing repeats, every event would be stored, counted and analysed a second time."""

    def totals():
        return sql(
            "SELECT (SELECT count(*) FROM hia.raw_events) AS raw, (SELECT count(*) FROM hia.normalized_events) AS normalized, "
            "(SELECT count(*) FROM hia.normalization_failures) AS failures, (SELECT count(*) FROM hia.detection_alerts) AS alerts, "
            "(SELECT count(*) FROM hia.quarantined_messages) AS quarantined"
        )

    def add(seconds):
        identity = f"resend-{secrets.token_hex(4)}"
        output, errors = write(identity, 10, seconds).communicate(timeout=120)
        if errors and not output:
            raise SystemExit(errors)
        sent = json.loads(output)["sent"]
        settle(identity, sent)
        return report(identity, sent)

    first = add(6)
    time.sleep(3)
    before = totals()
    compose("stop", *COLLECTORS.values())
    ends = positions("rewind")
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    compose("start", *COLLECTORS.values())
    # The events really have to reach the backend again; the logs are finished when no more deliveries arrive.
    accepted, quiet, deadline = {}, 0, time.monotonic() + 120
    while quiet < 5 and time.monotonic() < deadline:
        time.sleep(3)
        latest = {}
        for honeypot, collector in COLLECTORS.items():
            logs = subprocess.run(["docker", "logs", "--since", since, name(collector)], capture_output=True, text=True)
            latest[honeypot] = len(re.findall(r"HTTP status=2\d\d", logs.stdout + logs.stderr))
        quiet = quiet + 1 if latest == accepted and all(latest.values()) else 0
        accepted = latest
    after = totals()
    # A running collector keeps its position file locked.
    compose("stop", *COLLECTORS.values())
    now = positions("read")
    compose("start", *COLLECTORS.values())
    # New events must still be stored.
    later = add(3)
    result = {"bytesReadAgain": ends, "deliveriesAcceptedAgain": accepted, "before": before, "after": after}
    result |= {
        part: {key: value[key] for key in ("sent", "stored", "duplicates")}
        for part, value in (("firstEvents", first), ("laterEvents", later))
    }
    print(json.dumps(result, indent=1))
    passed = (
        before == after
        and all(now[name] >= end > 0 for name, end in ends.items())
        and all(accepted.values())
        and all(part["sent"] == part["stored"] and part["duplicates"] == 0 for part in (first, later))
    )
    print("DC-FR-08", "PASS" if passed else "FAIL")
    return 0 if passed else 1


def isolation():
    details = {
        service: json.loads(run("docker", "inspect", name(service), "--format", "{{json .NetworkSettings.Networks}}"))
        for service in SERVICES
    }
    targets = [
        (service, port, network["IPAddress"])
        for service, port in (("postgres", 5432), ("rabbitmq", 5672), ("web-api", 3100), ("backend-ingestion", 8443))
        for network in details[service].values()
    ]
    probe = (
        "import json,socket,sys\nout=[]\nfor name,port,ip in json.load(sys.stdin):\n for host in dict.fromkeys((name,ip)):\n"
        "  try: socket.create_connection((host,port),3).close(); r='CONNECTED'\n  except OSError as e: r=type(e).__name__\n  out.append([name,host,port,r])\nprint(json.dumps(out))"
    )
    failed = False
    # A client on each target's own network must connect, or a refusal would prove nothing.
    for service, port, address in targets:
        network = next(key for key, value in details[service].items() if value["IPAddress"] == address)
        control = json.loads(
            run(
                "docker",
                "run",
                "--rm",
                "-i",
                "--network",
                network,
                "--entrypoint",
                PYTHON["cowrie"],
                CLIENT,
                "-c",
                probe,
                data=json.dumps([[service, port, address]]),
            )
        )
        reachable = any(result == "CONNECTED" for *_, result in control)
        print("control", service, network, "reachable" if reachable else "NOT REACHABLE")
        failed |= not reachable
    for honeypot in ("cowrie", "opencanary"):
        outside = [["internet", 53, "1.1.1.1"], ["host", 3198, "host.docker.internal"]]
        results = json.loads(
            run(
                "docker",
                "exec",
                "-i",
                name(honeypot),
                PYTHON[honeypot],
                "-c",
                probe,
                data=json.dumps([*targets, *outside]),
            )
        )
        connected = [r for r in results if r[3] == "CONNECTED"]
        print(
            json.dumps(
                {
                    "from": honeypot,
                    "networks": list(details[honeypot]),
                    "attempts": len(results),
                    "connected": connected,
                    "outcomes": sorted({r[3] for r in results}),
                }
            )
        )
        failed |= bool(connected)
    print("NFR-SEC-02", "FAIL" if failed else "PASS")
    return int(failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "action", choices=["up", "down", "load", "outage", "honeypots", "bad-events", "resend", "isolation"]
    )
    parser.add_argument("service", nargs="?", choices=["backend-ingestion", "rabbitmq", "postgres", "raw-event-worker"])
    parser.add_argument("--seconds", type=int, help="length of the load (default 300) or outage (default 30)")
    options = parser.parse_args()
    if (options.action == "outage") != (options.service is not None):
        parser.error("outage, and only outage, needs a service")
    action = {
        "up": up,
        "down": down,
        "honeypots": honeypots,
        "bad-events": bad_events,
        "resend": resend,
        "isolation": isolation,
        "load": lambda: load(options.seconds or 300),
        "outage": lambda: outage(options.service, options.seconds or 30),
    }[options.action]
    sys.exit(action() or 0)
