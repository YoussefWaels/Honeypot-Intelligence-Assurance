"""Exercise the assessment command against simulated failures in the isolated hia-phase75-isolated project.

Requires its postgres and rabbitmq services, already migrated. It creates and removes its own containers,
never contacts the operational project, and never mounts the Docker socket. The insecure container is
created for inspection but not started.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import time

import assess
from assess import IMAGE, ROOT, Lab, docker

PROJECT = "hia-phase75-isolated"
COMPOSE = ["compose", "-f", str(ROOT / "infrastructure" / "phase75" / "compose.yaml"), "--project-name", PROJECT, "--profile", "worker"]
PG, MQ = f"{PROJECT}-postgres-1", f"{PROJECT}-rabbitmq-1"
CLI, POT = f"{PROJECT}-cli", f"{PROJECT}_cowrie_lab"
VOLUMES = []
OWN = [f"{PROJECT}-{name}" for name in ("cowrie-1", "worker-1", "collector", "backend", "insecure")] + [CLI]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@dataclass(frozen=True)
class IsolatedLab(Lab):
    project: str = PROJECT
    honeypots: dict = field(default_factory=lambda: {"cowrie-lab": ("cowrie", "fluent-bit-ingestion")})
    worker: str = "worker"

    def command(self, *arguments, directory=None):
        docker("exec", CLI, "rm", "-rf", "/run/assurance")
        if directory:
            docker("cp", f"{directory}/.", f"{CLI}:/run/assurance")
        return subprocess.run(["docker", "exec", CLI, "node", "dist/modules/assurance/cli.js", *arguments], capture_output=True, timeout=120)


def labelled(service):
    return ["--label", f"com.docker.compose.project={PROJECT}", "--label", f"com.docker.compose.service={service}",
            "--label", "com.docker.compose.oneoff=False"]


def expect(label, assessment, expected):
    actual = {c["checkId"]: c["status"] for c in assessment["checks"]}
    require(assessment["state"] == "completed", f"{label}: assessment did not complete")
    for check, status in expected.items():
        require(actual[check] == status, f"{label}: {check} is {actual[check]}, expected {status}")
    print(f"{label}: overall {assessment['overallResult']}; " + ", ".join(f"{c}={s}" for c, s in expected.items()), flush=True)


def setup():
    # Path classification, including the socket, is tested without creating such a mount.
    for source, destination, kind in (("/var/run/docker.sock", "/x", "docker-socket"), ("//./pipe/docker_engine", "/x", "docker-socket"),
                                      ("/etc/ssl", "/x", "system"), ("C:\\Users\\someone", "/x", "system"), ("C:\\", "/x", "system"), ("/", "/x", "system"),
                                      ("/srv/data", "/x", "host"), (str(ROOT / "infrastructure" / "a"), "/x", "repository"),
                                      ("/run/desktop/mnt/host/c/Users/someone", "/x", "system")):
        require(assess.classify(source, destination)[0] == kind, f"{source} misclassified")
    require(assess.classify(str(ROOT / "infrastructure" / "a"), "/x")[1] == "infrastructure/a", "Repository path is not relative")
    if "hia-consumer" not in docker("exec", MQ, "rabbitmqctl", "-q", "list_users").decode():
        docker("exec", MQ, "rabbitmqctl", "-q", "add_user", "hia-consumer", "phase75-synthetic-consumer")
    docker("exec", MQ, "rabbitmqctl", "-q", "set_permissions", "-p", "hia", "hia-consumer", "^$", "^$", r"^hia\.raw\.events$")
    docker("run", "-d", "--name", CLI, "--user", "0:0", "--network", f"{PROJECT}_lab",
           *(a for k, v in {"DATABASE_HOST": "postgres", "DATABASE_NAME": "hia", "DATABASE_USER": "hia_app", "DATABASE_PASSWORD_FILE": "/tmp/app",
                            "RABBITMQ_HOST": "rabbitmq", "RABBITMQ_USER": "hia-consumer", "RABBITMQ_VHOST": "hia",
                            "RABBITMQ_PASSWORD_FILE": "/tmp/consumer"}.items() for a in ("-e", f"{k}={v}")),
           "--entrypoint", "sh", IMAGE, "-c", "printf phase75-synthetic-app >/tmp/app; printf phase75-synthetic-consumer >/tmp/consumer; exec sleep 900")
    docker("exec", CLI, "node", "--input-type=module", "-e", """import { connect } from 'amqplib';
      const c = await connect('amqp://phase75-test:phase75-synthetic-broker@rabbitmq:5672/hia'); const ch = await c.createChannel();
      await ch.assertQueue('hia.raw.events', { durable: true }); await c.close();""")
    docker("exec", CLI, "node", "dist/modules/assurance/cli.js", "register-lab")
    docker(*COMPOSE, "up", "-d", "--no-deps", "--pull", "never", "worker", "cowrie")
    # A synthetic secret in the environment and registry must never appear in collected data.
    docker("run", "-d", "--name", f"{PROJECT}-backend", *labelled("backend-ingestion"), "--network", f"{PROJECT}_lab",
           "-e", "INGESTION_SOURCES_FILE=/tmp/sources.json", "-e", "API_TOKEN=synthetic-secret-value", "--entrypoint", "sh", IMAGE, "-c",
           """echo '[{"id":"cowrie-lab","type":"cowrie","tokenSha256":"synthetic-secret-value"}]' >/tmp/sources.json; exec sleep 900""")
    volumes = json.loads(docker("inspect", f"{PROJECT}-cowrie-1", "--format", "{{json .Mounts}}"))
    # The collector refers to these by name, so removing the containers does not remove them.
    VOLUMES.extend(m["Name"] for m in volumes if m["Type"] == "volume")
    volume = VOLUMES[0]
    docker("run", "-d", "--name", f"{PROJECT}-collector", *labelled("fluent-bit-ingestion"), "--network", f"{PROJECT}_lab",
           "--volume", f"{volume}:/logs:ro", "--entrypoint", "sleep", IMAGE, "900")
    deadline = time.monotonic() + 40
    while docker("inspect", f"{PROJECT}-worker-1", "--format", "{{.State.Status}}").strip() != b"running" or not (
            assess.ask({"name": f"{PROJECT}-worker-1", "status": "running"}, "fetch('http://127.0.0.1:3001/ready').then(r=>console.log(r.status===200))")):
        require(time.monotonic() < deadline, "Worker did not become ready")
        time.sleep(1)
    time.sleep(3)


def main():
    lab = IsolatedLab()
    setup()
    healthy = assess.assess(lab, "cowrie-lab")
    expect("healthy", healthy, {c["checkId"]: "Not Assessed" if c["checkId"] == "pipeline.event-collection" else "Passed" for c in healthy["checks"]})
    service = next(c for c in healthy["checks"] if c["checkId"] == "health.expected-services")["evidence"]
    instance = json.loads(lab.command("list").stdout)[0]
    collected = json.dumps(assess.snapshot(lab, "cowrie-lab"))
    require("synthetic-secret-value" not in collected + json.dumps(healthy) and "phase75-synthetic" not in collected, "Collected data contains a secret")
    require(ROOT.as_posix().lower() not in collected.replace("\\\\", "/").lower(), "Collected data contains a host path")
    log = docker("exec", f"{PROJECT}-cowrie-1", "/cowrie/cowrie-env/bin/python3", "-c", "print(open('/cowrie/cowrie-git/var/log/cowrie/cowrie.json').read())").decode()
    events = [json.loads(line) for line in log.splitlines() if line.strip()]
    events = sorted(e["eventid"] for e in events if e.get("src_ip") == service["probeAddress"])
    require(events and not any("login" in e or "command" in e for e in events), "Probe produced unexpected events")
    print(f"Probe from {service['probeAddress']} produced only: {', '.join(events)}; no secrets or host paths collected", flush=True)

    # Stale data, and data that could not be collected.
    directory = Path(assess.tempfile.mkdtemp(prefix="verify-", dir=assess.RUNTIME))
    try:
        assess.collect(lab, instance, directory)
        path = directory / "snapshot.json"
        old = json.loads(path.read_text(encoding="utf-8"))
        old["capturedAt"] = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat().replace("+00:00", "Z")
        path.write_text(json.dumps(old), encoding="utf-8")
        (directory / "probe.json").unlink()
        stale = json.loads(lab.command("assess", "cowrie-lab", directory=directory).stdout)
    finally:
        assess.shutil.rmtree(directory, ignore_errors=True)
    expect("stale snapshot, no probe", stale, {c: "Not Assessed" for c in (
        "health.honeypot-container", "health.expected-services", "network.unexpected-services", "network.isolation", "configuration.privileges")})

    # Everything the checks depend on fails at once, with an insecure honeypot definition.
    docker("rm", "-f", "-v", f"{PROJECT}-cowrie-1")
    docker("stop", f"{PROJECT}-collector", f"{PROJECT}-worker-1")
    docker("exec", f"{PROJECT}-backend", "sh", "-c", "echo '[]' >/tmp/sources.json")
    docker("create", "--name", f"{PROJECT}-insecure", *labelled("cowrie"), "--network", f"{PROJECT}_lab", "--user", "0", "--privileged", "--cap-add", "NET_ADMIN",
           "--publish", "2222:2222", "--volume", f"{ROOT / 'docs'}:/docs", "--entrypoint", "sleep", IMAGE, "1")
    expect("insecure and stopped", assess.assess(lab, "cowrie-lab"), {
        "health.honeypot-container": "Failed", "health.expected-services": "Failed", "network.unexpected-services": "Not Assessed",
        "network.published-ports": "Failed", "network.isolation": "Failed", "configuration.privileges": "Failed", "configuration.mounts": "Failed",
        "configuration.resource-limits": "Warning", "configuration.source-identity": "Failed", "pipeline.collector": "Failed",
        "pipeline.rabbitmq": "Warning", "pipeline.worker": "Failed"})
    docker("rm", f"{PROJECT}-insecure")

    # A running stand-in with the wrong service on 2222 and an extra open port, and no broker.
    docker("run", "-d", "--name", f"{PROJECT}-insecure", *labelled("cowrie"), "--network", POT, "--network-alias", "cowrie", "--user", "1000",
           "--cap-drop", "ALL", "--entrypoint", "node", IMAGE, "-e",
           "for (const p of [2222, 8080]) require('net').createServer(s => { s.on('error', () => {}); s.end('hello\\r\\n'); }).listen(p)")
    docker("stop", MQ)
    time.sleep(2)
    expect("wrong services, broker down", assess.assess(lab, "cowrie-lab"), {
        "health.honeypot-container": "Passed", "health.expected-services": "Failed", "network.unexpected-services": "Failed", "pipeline.rabbitmq": "Failed"})
    print("Isolated assessment verification passed")


if __name__ == "__main__":
    code = 0
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, StopIteration) as error:
        print(f"Verification failed: {type(error).__name__}: {error}", file=sys.stderr)
        code = 1
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", *OWN], capture_output=True, timeout=60)
        if VOLUMES:
            subprocess.run(["docker", "volume", "rm", *VOLUMES], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", POT], capture_output=True, timeout=30)
    sys.exit(code)
