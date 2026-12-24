"""Exercise the assessment command against simulated failures in the isolated hia-phase75-isolated project.

Requires its postgres and rabbitmq services, already migrated. It runs a complete separate pipeline: Cowrie,
Fluent Bit with the laboratory configuration, the HTTPS backend, RabbitMQ and the worker, with synthetic
credentials. It creates and removes its own containers and volumes, never contacts the operational project,
and never mounts the Docker socket. The insecure container is created for inspection but not started.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

import assess
from assess import CLIENT_IMAGE, IMAGE, ROOT, Lab, docker

sys.path.insert(0, str(ROOT / "infrastructure" / "ingestion"))
import generate_secrets

PROJECT = "hia-phase75-isolated"
COMPOSE = [
    "compose",
    "-f",
    str(ROOT / "infrastructure" / "phase75" / "compose.yaml"),
    "--project-name",
    PROJECT,
    "--profile",
    "worker",
]
PG, MQ = f"{PROJECT}-postgres-1", f"{PROJECT}-rabbitmq-1"
CLI, POT = f"{PROJECT}-cli", f"{PROJECT}_cowrie_lab"
FLUENT_BIT = "fluent/fluent-bit:5.2.2@sha256:eea52a2acac36efb36a1c19b14adce3b739ac2fe75aaa1a2cb6947a314db4caa"
LOGS, STATE = f"{PROJECT}_assurance_logs", f"{PROJECT}_assurance_state"
COWRIE, WORKER, COLLECTOR, BACKEND = (f"{PROJECT}-{name}" for name in ("cowrie-1", "worker-1", "collector", "backend"))
SECRETS = assess.RUNTIME / "isolated-secrets"
OWN = [f"{PROJECT}-{name}" for name in ("cowrie-1", "worker-1", "collector", "backend", "insecure")] + [CLI]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@dataclass(frozen=True)
class IsolatedLab(Lab):
    project: str = PROJECT
    honeypots: dict = field(default_factory=lambda: {"cowrie-lab": ("cowrie", "fluent-bit-ingestion")})
    worker: str = "worker"

    def added(self):
        return []

    def command(self, *arguments, directory=None, module="assurance"):
        if directory:
            docker("exec", CLI, "rm", "-rf", "/run/assurance")
            docker("cp", f"{directory}/.", f"{CLI}:/run/assurance")
        return subprocess.run(
            ["docker", "exec", CLI, "node", f"dist/modules/{module}/cli.js", *arguments],
            capture_output=True,
            timeout=120,
        )


def labelled(service):
    return [
        "--label",
        f"com.docker.compose.project={PROJECT}",
        "--label",
        f"com.docker.compose.service={service}",
        "--label",
        "com.docker.compose.oneoff=False",
    ]


def expect(label, assessment, expected):
    actual = {c["checkId"]: c["status"] for c in assessment["checks"]}
    require(assessment["state"] == "completed", f"{label}: assessment did not complete")
    for check, status in expected.items():
        require(actual[check] == status, f"{label}: {check} is {actual[check]}, expected {status}")
    print(
        f"{label}: overall {assessment['overallResult']}; " + ", ".join(f"{c}={s}" for c, s in expected.items()),
        flush=True,
    )


def setup():
    # Path classification, including the socket, is tested without creating such a mount.
    for source, destination, kind in (
        ("/var/run/docker.sock", "/x", "docker-socket"),
        ("//./pipe/docker_engine", "/x", "docker-socket"),
        ("/etc/ssl", "/x", "system"),
        ("C:\\Users\\someone", "/x", "system"),
        ("C:\\", "/x", "system"),
        ("/", "/x", "system"),
        ("/srv/data", "/x", "host"),
        (str(ROOT / "infrastructure" / "a"), "/x", "repository"),
        ("/run/desktop/mnt/host/c/Users/someone", "/x", "system"),
    ):
        require(assess.classify(source, destination)[0] == kind, f"{source} misclassified")
    require(
        assess.classify(str(ROOT / "infrastructure" / "a"), "/x")[1] == "infrastructure/a",
        "Repository path is not relative",
    )
    # One call, because each start of the tool takes several seconds.
    docker(
        "exec",
        MQ,
        "rabbitmqctl",
        "-q",
        "eval",
        """catch rabbit_auth_backend_internal:add_user(<<"hia-consumer">>, <<"phase75-synthetic-consumer">>, <<"verify">>),
      rabbit_auth_backend_internal:set_permissions(<<"hia-consumer">>, <<"hia">>, <<"^$">>, <<"^$">>, <<"^hia\\\\.raw\\\\.events$">>, <<"verify">>).""",
    )
    docker(
        "run",
        "-d",
        "--name",
        CLI,
        "--user",
        "0:0",
        "--network",
        f"{PROJECT}_lab",
        *(
            a
            for k, v in {
                "DATABASE_HOST": "postgres",
                "DATABASE_NAME": "hia",
                "DATABASE_USER": "hia_app",
                "DATABASE_PASSWORD_FILE": "/tmp/app",
                "RABBITMQ_HOST": "rabbitmq",
                "RABBITMQ_USER": "hia-consumer",
                "RABBITMQ_VHOST": "hia",
                "RABBITMQ_PASSWORD_FILE": "/tmp/consumer",
                "ASSURANCE_WAIT_MS": "3000",
            }.items()
            for a in ("-e", f"{k}={v}")
        ),
        "--entrypoint",
        "sh",
        IMAGE,
        "-c",
        "printf phase75-synthetic-app >/tmp/app; printf phase75-synthetic-consumer >/tmp/consumer; exec sleep 900",
    )
    docker("exec", CLI, "node", "dist/modules/assurance/cli.js", "register-lab")
    # The laboratory generator, writing a throwaway certificate chain and collector token to the ignored runtime directory.
    assess.shutil.rmtree(SECRETS, ignore_errors=True)
    SECRETS.mkdir(parents=True)
    docker(
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--user",
        "999:999",
        "--mount",
        f"type=bind,source={SECRETS},target=/output",
        "--entrypoint",
        "/cowrie/cowrie-env/bin/python3",
        CLIENT_IMAGE,
        "-",
        data=("tls_only = False\n" + generate_secrets.SOURCE).encode(),
    )
    # A second identity, used later to attribute events to the wrong source.
    other = "synthetic-other-source-token"
    sources = json.loads((SECRETS / "sources.json").read_text())
    (SECRETS / "sources.json").write_text(
        json.dumps(
            [*sources, {"id": "other-lab", "type": "cowrie", "tokenSha256": hashlib.sha256(other.encode()).hexdigest()}]
        )
    )
    (SECRETS / "other-output.conf").write_text(
        generate_secrets.OUTPUT_TEMPLATE.read_text(encoding="utf-8")
        .replace("cowrie-lab", "other-lab")
        .replace("@TOKEN@", other)
    )
    lab_network = ["--network", f"{PROJECT}_lab"]
    # A synthetic secret in the environment must never appear in collected data.
    docker(
        "run",
        "-d",
        "--name",
        BACKEND,
        *labelled("backend-ingestion"),
        *lab_network,
        "--network-alias",
        "backend-ingestion",
        "--user",
        "0:0",
        "--memory",
        "256m",
        "--mount",
        f"type=bind,source={SECRETS},target=/run/ingestion,readonly",
        *(
            a
            for k, v in {
                "NODE_ENV": "production",
                "HOST": "0.0.0.0",
                "PORT": "8443",
                "INGESTION_SINK": "rabbitmq",
                "INGESTION_SOURCES_FILE": "/run/ingestion/sources.json",
                "TLS_CERT_FILE": "/run/ingestion/tls-v2/server.pem",
                "TLS_KEY_FILE": "/run/ingestion/tls-v2/server-key.pem",
                "RABBITMQ_HOST": "rabbitmq",
                "RABBITMQ_USER": "phase75-test",
                "RABBITMQ_VHOST": "hia",
                "RABBITMQ_PASSWORD_FILE": "/tmp/broker",
                "API_TOKEN": "synthetic-secret-value",
            }.items()
            for a in ("-e", f"{k}={v}")
        ),
        "--entrypoint",
        "sh",
        IMAGE,
        "-c",
        "printf phase75-synthetic-broker >/tmp/broker; exec node dist/server.js",
    )
    # Creates the network with its isolation settings; the container itself needs a named log volume, as in the laboratory.
    docker(*COMPOSE, "create", "--no-recreate", "--pull", "never", "cowrie")
    docker("rm", "-f", "-v", COWRIE)
    config = ROOT / "infrastructure" / "cowrie"
    docker(
        "run",
        "-d",
        "--name",
        COWRIE,
        *labelled("cowrie"),
        "--network",
        POT,
        "--network-alias",
        "cowrie",
        "--dns",
        "127.0.0.1",
        "--user",
        "999:999",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "128",
        "--volume",
        f"{LOGS}:/cowrie/cowrie-git/var/log/cowrie",
        "--mount",
        f"type=bind,source={config / 'cowrie.cfg'},target=/cowrie/cowrie-git/etc/cowrie.cfg,readonly",
        "--mount",
        f"type=bind,source={config / 'userdb.lab.txt'},target=/cowrie/cowrie-git/etc/userdb.txt,readonly",
        CLIENT_IMAGE,
    )
    start_collector("http-output.conf")
    docker(*COMPOSE, "up", "-d", "--no-deps", "--pull", "never", "worker")
    ready()
    deadline = time.monotonic() + 40
    while not cowrie("print(any(':08AE ' in l and ' 0A ' in l for l in open('/proc/net/tcp')))").startswith("True"):
        require(time.monotonic() < deadline, "Cowrie did not start")
        time.sleep(1)


def cowrie(source):
    return docker("exec", COWRIE, "/cowrie/cowrie-env/bin/python3", "-c", source).decode()


def sql(query):
    return (
        docker(
            "exec",
            "-i",
            PG,
            "psql",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "hia_admin",
            "-d",
            "hia",
            data=query.encode(),
        )
        .decode()
        .strip()
    )


def start_collector(output):
    docker(
        "run",
        "-d",
        "--name",
        COLLECTOR,
        *labelled("fluent-bit-ingestion"),
        "--network",
        f"{PROJECT}_lab",
        "--user",
        "65532:65532",
        "--group-add",
        "999",
        "--memory",
        "128m",
        "--volume",
        f"{LOGS}:/cowrie-logs:ro",
        "--volume",
        f"{STATE}:/home/nonroot",
        "--mount",
        f"type=bind,source={ROOT / 'infrastructure' / 'fluent-bit' / 'ingestion.conf'},target=/fluent-bit/etc/ingestion.conf,readonly",
        "--mount",
        f"type=bind,source={SECRETS / output},target=/run/ingestion/http-output.conf,readonly",
        "--mount",
        f"type=bind,source={SECRETS / 'tls-v2' / 'ca.pem'},target=/run/ingestion/ca.pem,readonly",
        FLUENT_BIT,
        "-c",
        "/fluent-bit/etc/ingestion.conf",
    )


def ready():
    deadline = time.monotonic() + 40
    while not assess.ask(
        {"name": WORKER, "status": "running"},
        "fetch('http://127.0.0.1:3001/analysis').then(r=>console.log(r.status===200))",
    ):
        require(time.monotonic() < deadline, "Worker did not become ready")
        time.sleep(1)


def evidence(assessment, check="pipeline.event-collection"):
    return next(c["evidence"] for c in assessment["checks"] if c["checkId"] == check)


def expect_step(label, assessment, last, finding=None):
    trace = evidence(assessment)
    require(
        trace.get("lastConfirmedStep") == last,
        f"{label}: last confirmed step is {trace.get('lastConfirmedStep')}, reason {trace.get('reason')}",
    )
    require(
        not finding or any(finding in f for f in trace["findings"]), f"{label}: findings are {trace.get('findings')}"
    )
    print(
        f"{label}: last confirmed step '{last}'{'; ' + '; '.join(trace.get('findings', [])) if finding else ''}",
        flush=True,
    )


def verify_interruptions(lab):
    docker("stop", WORKER)
    result = assess.assess(lab, "cowrie-lab")
    expect_step("worker stopped", result, "forwarded by the collector", "was not stored within")
    gaps = evidence(result, "pipeline.collection-gaps")
    require(
        gaps["processing"] == "stopped"
        and gaps["queuedMessages"] > 0
        and gaps["inTransit"] > 0
        and gaps["possiblyMissing"] == 0,
        f"Paused processing: {gaps}",
    )
    docker("start", WORKER)
    ready()

    docker("stop", BACKEND)
    result = assess.assess(lab, "cowrie-lab")
    expect_step("backend stopped", result, "recorded by the honeypot", "still in the collector's buffer")
    require(
        evidence(result, "pipeline.collection-gaps")["inCollectorBuffer"] > 0,
        "Buffered events were not reported in transit",
    )
    docker("start", BACKEND)

    docker("stop", COLLECTOR)
    expect_step(
        "collector stopped", assess.assess(lab, "cowrie-lab"), "recorded by the honeypot", "no accepted delivery"
    )


def verify_gaps(lab):
    run = f"synthetic-{time.time_ns()}"
    # Ten-minute-old log lines are delivered normally; then one stored copy is removed and another is duplicated.
    old = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    lines = [
        json.dumps(
            {"eventid": "cowrie.session.connect", "timestamp": old, "session": f"{run}-{n}", "src_ip": "192.0.2.80"}
        )
        for n in range(4)
    ]
    cowrie(f"open('/cowrie/cowrie-git/var/log/cowrie/cowrie.json', 'a').write({chr(10).join(lines) + chr(10)!r})")
    # Cowrie writes at its own file position, so it must reopen the log or it would overwrite these lines.
    docker("restart", COWRIE)
    synthetic = f"SELECT count(*) FROM hia.normalized_events WHERE session_id LIKE '{run}-%'"
    deadline = time.monotonic() + 40
    while sql(synthetic) != "4":
        require(time.monotonic() < deadline, "Synthetic history was not delivered")
        time.sleep(1)
    sql(f"""CREATE TEMP TABLE lost AS SELECT raw_event_id AS id FROM hia.normalized_events WHERE session_id = '{run}-0';
      DELETE FROM hia.normalized_events WHERE raw_event_id IN (SELECT id FROM lost); DELETE FROM hia.raw_events WHERE publication_id IN (SELECT id FROM lost);
      INSERT INTO hia.raw_events(publication_id, source_id, honeypot_type, received_at, envelope_version, raw_event)
        SELECT gen_random_uuid(), source_id, honeypot_type, received_at, envelope_version, raw_event FROM hia.raw_events r
        JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id WHERE n.session_id = '{run}-1';""")
    # From here, events arrive under another authenticated identity and are normalized with the wrong category.
    docker("rm", "-f", COLLECTOR)
    start_collector("other-output.conf")
    sql("""CREATE OR REPLACE FUNCTION hia.synthetic_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.category = 'other'; RETURN NEW; END $$;
      CREATE OR REPLACE TRIGGER synthetic_fault BEFORE INSERT ON hia.normalized_events FOR EACH ROW EXECUTE FUNCTION hia.synthetic_fault();""")
    result = assess.assess(lab, "cowrie-lab")
    expect_step(
        "wrong source and normalization", result, "raw event stored exactly", "incorrect fields: category, sourceId"
    )
    gaps = evidence(result, "pipeline.collection-gaps")
    require(
        (gaps["possiblyMissing"], gaps["duplicates"]) == (1, 1) and gaps["firstUnmatchedAt"][:19] == old[:19],
        f"Gap and duplicate: {gaps}",
    )
    print(f"removed and duplicated copies: possiblyMissing 1, duplicates 1, inTransit {gaps['inTransit']}", flush=True)
    sql("DROP TRIGGER synthetic_fault ON hia.normalized_events; DROP FUNCTION hia.synthetic_fault()")

    # A rotated log is still compared, until it cannot be read.
    cowrie(
        "import os; p='/cowrie/cowrie-git/var/log/cowrie/cowrie.json'; os.rename(p, p + '.2026-01-01'); open(p, 'w').close()"
    )
    docker("restart", COWRIE)
    time.sleep(5)
    gaps = evidence(assess.assess(lab, "cowrie-lab"), "pipeline.collection-gaps")
    require(
        gaps["rotatedFilesRead"] == 1
        and not gaps["notAssessedPeriods"]
        and gaps["possiblyMissing"] == 1
        and gaps["duplicates"] == 1,
        f"Rotation: {gaps}",
    )
    cowrie("import os; os.chmod('/cowrie/cowrie-git/var/log/cowrie/cowrie.json.2026-01-01', 0)")
    gaps = evidence(assess.assess(lab, "cowrie-lab"), "pipeline.collection-gaps")
    require(
        len(gaps["notAssessedPeriods"]) == 1 and gaps["notAssessedPeriods"][0].endswith("rotated_log_unavailable"),
        f"Unreadable rotation: {gaps}",
    )
    print("rotated log: compared while readable, otherwise its period is not assessed", flush=True)
    require(
        sql("SELECT count(*) FROM hia.detection_alerts WHERE source_id IN ('cowrie-lab', 'other-lab')") == "0",
        "Test activity raised an alert",
    )


def verify_platform(lab):
    require(
        sql("SELECT count(*) FROM hia.raw_events WHERE source_id = 'cowrie-lab'") == "0",
        "Recreate the isolated services before another run",
    )
    healthy = assess.assess(lab, "cowrie-lab")
    expect("healthy", healthy, {c["checkId"]: "Passed" for c in healthy["checks"]})
    expect_step("healthy", healthy, "linked to its raw event")
    service = next(c for c in healthy["checks"] if c["checkId"] == "health.expected-services")["evidence"]
    collected = json.dumps(assess.snapshot(lab, "cowrie-lab"))
    digests = [s["tokenSha256"] for s in json.loads((SECRETS / "sources.json").read_text())]
    require(
        not any(
            secret in collected + json.dumps(healthy)
            for secret in ("synthetic-secret-value", "phase75-synthetic", "synthetic-invalid", "hia-test-", *digests)
        ),
        "Collected data contains a secret or event content",
    )
    require(
        ROOT.as_posix().lower() not in collected.replace("\\\\", "/").lower(), "Collected data contains a host path"
    )
    log = docker(
        "exec",
        f"{PROJECT}-cowrie-1",
        "/cowrie/cowrie-env/bin/python3",
        "-c",
        "print(open('/cowrie/cowrie-git/var/log/cowrie/cowrie.json').read())",
    ).decode()
    events = [json.loads(line) for line in log.splitlines() if line.strip()]
    probed = {e["session"] for e in events if e.get("src_ip") == service["probeAddress"] and "username" not in e}
    logins = {e["session"] for e in events if "username" in e}
    # The interaction container can reuse the probe's address, so its session is separated by the login it contains.
    events = sorted(e["eventid"] for e in events if e.get("session") in probed - logins)
    require(events and not any("login" in e or "command" in e for e in events), "Probe produced unexpected events")
    print(
        f"Probe from {service['probeAddress']} produced only: {', '.join(events)}; no secrets or host paths collected",
        flush=True,
    )

    # Stale data, and data that could not be collected.
    def age(directory):
        path = directory / "snapshot.json"
        old = json.loads(path.read_text(encoding="utf-8"))
        old["capturedAt"] = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat().replace("+00:00", "Z")
        path.write_text(json.dumps(old), encoding="utf-8")
        for name in ("probe", "collection"):
            (directory / f"{name}.json").unlink()

    stale = assess.assess(lab, "cowrie-lab", collected=age)
    expect(
        "stale snapshot, no probe",
        stale,
        {
            c: "Not Assessed"
            for c in (
                "health.honeypot-container",
                "health.expected-services",
                "network.unexpected-services",
                "network.isolation",
                "configuration.privileges",
                "pipeline.event-collection",
                "pipeline.collection-gaps",
            )
        },
    )

    # Everything the checks depend on fails at once, with an insecure honeypot definition.
    docker("rm", "-f", "-v", f"{PROJECT}-cowrie-1")
    docker("stop", f"{PROJECT}-collector", f"{PROJECT}-worker-1")
    (SECRETS / "sources.json").write_text("[]")
    docker(
        "create",
        "--name",
        f"{PROJECT}-insecure",
        *labelled("cowrie"),
        "--network",
        f"{PROJECT}_lab",
        "--user",
        "0",
        "--privileged",
        "--cap-add",
        "NET_ADMIN",
        "--publish",
        "2222:2222",
        "--volume",
        f"{ROOT / 'docs'}:/docs",
        "--entrypoint",
        "sleep",
        IMAGE,
        "1",
    )
    expect(
        "insecure and stopped",
        assess.assess(lab, "cowrie-lab"),
        {
            "health.honeypot-container": "Failed",
            "health.expected-services": "Failed",
            "network.unexpected-services": "Not Assessed",
            "network.published-ports": "Failed",
            "network.isolation": "Failed",
            "configuration.privileges": "Failed",
            "configuration.mounts": "Failed",
            "configuration.resource-limits": "Warning",
            "configuration.source-identity": "Failed",
            "pipeline.collector": "Failed",
            "pipeline.rabbitmq": "Warning",
            "pipeline.worker": "Failed",
        },
    )
    docker("rm", f"{PROJECT}-insecure")

    # A running stand-in with the wrong service on 2222 and an extra open port, and no broker.
    docker(
        "run",
        "-d",
        "--name",
        f"{PROJECT}-insecure",
        *labelled("cowrie"),
        "--network",
        POT,
        "--network-alias",
        "cowrie",
        "--user",
        "1000",
        "--cap-drop",
        "ALL",
        "--entrypoint",
        "node",
        IMAGE,
        "-e",
        "for (const p of [2222, 8080]) require('net').createServer(s => { s.on('error', () => {}); s.end('hello\\r\\n'); }).listen(p)",
    )
    docker("stop", MQ)
    time.sleep(2)
    expect(
        "wrong services, broker down",
        assess.assess(lab, "cowrie-lab"),
        {
            "health.honeypot-container": "Passed",
            "health.expected-services": "Failed",
            "network.unexpected-services": "Failed",
            "pipeline.rabbitmq": "Failed",
        },
    )


def verify_requests(lab):
    def cli(*arguments):
        return json.loads(lab.command(*arguments).stdout)

    request = cli("request", "cowrie-lab")
    require(
        cli("request", "cowrie-lab")["requestId"] == request["requestId"],
        "A second request was not combined with the first",
    )
    time.sleep(2)
    require(cli("status", request["requestId"])["state"] == "pending", "Request did not stay pending without a runner")
    require(lab.command("request", "unregistered").returncode == 1, "An unregistered instance was accepted")
    print("request: stays pending without a runner; unregistered instance refused", flush=True)

    # Two runners compete for one request; meanwhile a direct assessment of the instance is refused.
    with ThreadPoolExecutor(3) as pool:
        runners = [pool.submit(assess.process_requests, lab, 6) for _ in range(2)]
        deadline = time.monotonic() + 30
        while cli("status", request["requestId"])["state"] == "pending":
            require(time.monotonic() < deadline, "Request was not claimed")
        require(lab.command("begin", "cowrie-lab").returncode == 1, "A concurrent assessment was started")
        waiting = cli("request", "cowrie-lab")
        results = sorted(r.result() for r in runners)
    status, queued = cli("status", request["requestId"]), cli("status", waiting["requestId"])
    require(status["state"] == "completed" and status["overallResult"], f"Request finished as {status}")
    require(
        sum(done for done, _ in results) == (2 if queued["state"] == "completed" else 1)
        and not any(failed for _, failed in results),
        f"Runners reported {results}",
    )
    print(
        f"two runners: request assessed once ({status['overallResult']}); concurrent assessment refused; next request {queued['state']}",
        flush=True,
    )
    if queued["state"] == "pending":
        assess.process_requests(lab, 6)

    # A runner that fails releases the instance instead of blocking it.
    broken = cli("request", "cowrie-lab")
    collect, assess.collect = assess.collect, lambda *_: (_ for _ in ()).throw(RuntimeError("synthetic failure"))
    try:
        require(assess.process_requests(lab, 6) == (0, 1), "Failure was not reported")
    finally:
        assess.collect = collect
    require(cli("status", broken["requestId"])["state"] == "interrupted", "Failed assessment was not interrupted")

    history = cli("history", "cowrie-lab")
    require(
        len(history) >= 3
        and history[0]["state"] == "interrupted"
        and cli("latest", "cowrie-lab")["assessmentId"] == history[1]["assessmentId"],
        "History differs",
    )
    comparison = cli("compare", history[1]["assessmentId"], history[2]["assessmentId"])
    require(
        comparison["later"]["assessmentId"] == history[1]["assessmentId"] and len(comparison["checks"]) == 15,
        "Comparison differs",
    )
    report = lab.command("report", history[1]["assessmentId"]).stdout.decode()
    require(
        "Passing does not prove" in report and not any(t in report for t in ("hia-test-", "synthetic-invalid")),
        "Report content differs",
    )
    print("history, latest, comparison and report agree; failed run interrupted", flush=True)


def main():
    parts = {
        "platform": verify_platform,
        "interruptions": verify_interruptions,
        "gaps": verify_gaps,
        "requests": verify_requests,
    }
    parser = argparse.ArgumentParser(description="Verify assessments in the isolated project.")
    parser.add_argument(
        "part",
        choices=parts,
        help="run platform first, on newly created services; it ends by stopping the broker, so start that again before the others",
    )
    part = parser.parse_args().part
    setup()
    parts[part](IsolatedLab())
    print(f"Isolated {part} verification passed")


if __name__ == "__main__":
    code = 0
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, StopIteration) as error:
        print(f"Verification failed: {type(error).__name__}: {error}", file=sys.stderr)
        code = 1
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", *OWN], capture_output=True, timeout=60)
        subprocess.run(["docker", "volume", "rm", LOGS, STATE], capture_output=True, timeout=60)
        assess.shutil.rmtree(SECRETS, ignore_errors=True)
        subprocess.run(["docker", "network", "rm", POT], capture_output=True, timeout=30)
    sys.exit(code)
