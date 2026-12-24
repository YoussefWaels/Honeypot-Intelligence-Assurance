"""Create, start, stop, restart and remove honeypots, as requested on the website.

  python infrastructure/honeypots/manage.py list                show every honeypot and whether it should be running
  python infrastructure/honeypots/manage.py process-requests    carry out what was requested on the website, then exit
  python infrastructure/honeypots/manage.py up                  start the added honeypots that were not stopped on the website
  python infrastructure/honeypots/manage.py stop                stop the added honeypots; they keep their data

Runs on the Docker host, because no container has access to Docker. A request contains only an action, a registered honeypot and, for a new
one, a template and a name. What is run is defined here. The demo launcher and `assess.py --watch` carry out requests all the time.

An added honeypot belongs to the laboratory's Compose project and has its own network, volumes, collector and password. Its definition is in
`instances/<id>`, which Git ignores. Its settings and limits are those of the laboratory honeypot of the same type in compose.yaml.
"""

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
BACKEND_IMAGE = "hia-backend:phase-4"
PYTHON_IMAGE = "cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284"
PYTHON = {"cowrie": "/cowrie/cowrie-env/bin/python3", "opencanary": "/opencanary/.venv/bin/python"}
# The image declares these as volumes; empty read-only mounts avoid leaving anonymous ones behind.
HELPER = [
    "run",
    "--rm",
    "-i",
    "--pull",
    "never",
    "--network",
    "none",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--memory",
    "128m",
    "--memory-swap",
    "128m",
    "--cpus",
    "0.5",
    "--pids-limit",
    "32",
    "--tmpfs",
    "/cowrie/cowrie-git/etc:ro,size=1m",
    "--tmpfs",
    "/cowrie/cowrie-git/var:ro,size=1m",
    "--entrypoint",
    PYTHON["cowrie"],
]
INSTANCE_ID = re.compile(r"(ssh-server|web-server|file-server|web-and-file-server)-[0-9a-f]{4}")
READY_SECONDS, DELIVERY_SECONDS = 120, 60
# Settings that an added honeypot shares with the laboratory honeypot of its type. Its names, networks and volumes are its own.
SHARED = (
    "image",
    "user",
    "entrypoint",
    "command",
    "environment",
    "group_add",
    "dns",
    "restart",
    "privileged",
    "read_only",
    "cap_drop",
    "security_opt",
    "mem_limit",
    "memswap_limit",
    "cpus",
    "pids_limit",
    "stop_grace_period",
    "tmpfs",
    "logging",
)
ERRORS = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)


class Failure(RuntimeError):
    """A failure with a fixed code, which the website explains."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


def docker(*arguments, data=None, timeout=60):
    result = subprocess.run(["docker", *arguments], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"docker {arguments[0]} failed")
    return result.stdout


@dataclass(frozen=True)
class Lab:
    """One deployment. The tests use a separate copy of the infrastructure directory with its own project name."""

    project: str = "hia-cowrie-lab"
    honeypots: dict = field(
        default_factory=lambda: {
            "cowrie-lab": ("cowrie", "fluent-bit-ingestion"),
            "opencanary-lab": ("opencanary", "fluent-bit-opencanary-ingestion"),
        }
    )
    backend: str = "backend-ingestion"
    worker: str = "raw-event-worker"
    image: str = BACKEND_IMAGE
    infrastructure: Path = ROOT / "infrastructure"
    files: tuple = ("compose.yaml", "compose.dual.yaml")

    @property
    def instances(self):
        return self.infrastructure / "honeypots" / "instances"

    def added(self):
        """The honeypots created on the website that exist on this computer."""
        found = self.instances.iterdir() if self.instances.is_dir() else []
        return sorted(
            path.name for path in found if INSTANCE_ID.fullmatch(path.name) and (path / "compose.json").is_file()
        )

    def services(self, instance_id):
        """The names of the honeypot's service and its collector's."""
        return self.honeypots.get(instance_id) or (instance_id, f"{instance_id}-collector")

    def everything(self):
        return {instance_id: self.services(instance_id) for instance_id in [*self.honeypots, *self.added()]}

    def compose(self, *arguments, timeout=300):
        files = [self.infrastructure / name for name in self.files] + [
            self.instances / name / "compose.json" for name in self.added()
        ]
        result = subprocess.run(
            [
                "docker",
                "compose",
                "-p",
                self.project,
                *(part for path in files for part in ("-f", str(path))),
                "--profile",
                "*",
                *arguments,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
        if result.returncode:
            raise RuntimeError(
                f"docker compose {arguments[0]} failed: {result.stderr.decode(errors='replace').strip()[-400:]}"
            )
        return result.stdout

    def command(self, *arguments, directory=None, module="assurance"):
        """Run a backend command with the worker's restricted roles; its running container is not touched."""
        mount = ["--volume", f"{directory}:/run/assurance:ro"] if directory else []
        return subprocess.run(
            [
                "docker",
                "compose",
                "-p",
                self.project,
                *(part for name in self.files for part in ("-f", str(self.infrastructure / name))),
                "--profile",
                "worker",
                "run",
                "--rm",
                "--no-deps",
                "-T",
                *mount,
                "--entrypoint",
                "node",
                self.worker,
                f"dist/modules/{module}/cli.js",
                *arguments,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=300,
            env={**os.environ, "COMPOSE_IGNORE_ORPHANS": "true"},
        )


def command(lab, *arguments):
    result = lab.command(*arguments, module="honeypots")
    if result.returncode:
        raise RuntimeError(f"honeypot command {arguments[0]} failed")
    return json.loads(result.stdout) if result.stdout.strip() else None


def waiting(lab):
    """Whether honeypot operations and assessments are waiting. One small query, so that it can be asked every few seconds."""
    answer = docker(
        "exec",
        "-i",
        f"{lab.project}-postgres-1",
        "psql",
        "-U",
        "hia_app",
        "-d",
        "hia",
        "-qAtX",
        "-v",
        "ON_ERROR_STOP=1",
        timeout=30,
        data=b"""SELECT
      EXISTS (SELECT 1 FROM hia.honeypot_operations WHERE state = 'running' OR (state = 'pending' AND clock_timestamp() < expires_at)),
      EXISTS (SELECT 1 FROM hia.assessment_requests WHERE state = 'pending' AND clock_timestamp() < expires_at);""",
    )
    operations, assessments = answer.decode().strip().split("|")
    return operations == "t", assessments == "t"


def name_of(lab, service):
    return f"{lab.project}-{service}-1"


def state(lab, service):
    """The container's state, such as running or exited; None if there is no container."""
    found = docker("ps", "-a", "--filter", f"name=^{name_of(lab, service)}$", "--format", "{{.State}}").decode().split()
    return found[0] if found else None


def expected(instance):
    return sorted(service["port"] for service in instance["expectedServices"])


def wait_ready(lab, instance):
    """Wait until the honeypot listens on its ports. Connecting would be recorded as a visitor, so the ports are only looked up."""
    service, wanted = lab.services(instance["instanceId"])[0], set(expected(instance))
    source = (
        "print([int(l.split()[1].split(':')[1], 16) for l in list(open('/proc/net/tcp'))[1:] if l.split()[3] == '0A'])"
    )
    deadline = time.monotonic() + READY_SECONDS
    while time.monotonic() < deadline:
        if state(lab, service) == "exited":
            raise Failure("not_ready", "The honeypot stopped by itself")
        try:
            if wanted <= set(
                json.loads(
                    docker("exec", name_of(lab, service), PYTHON[instance["honeypotType"]], "-c", source, timeout=20)
                )
            ):
                return
        except (RuntimeError, ValueError, subprocess.TimeoutExpired):
            pass  # Still starting.
        time.sleep(2)
    raise Failure("not_ready", "The honeypot did not start answering in time")


def start(lab, instance):
    try:
        lab.compose("up", "-d", "--no-deps", "--no-build", *lab.services(instance["instanceId"]))
    except RuntimeError as error:
        raise Failure("start_failed", str(error)) from error
    wait_ready(lab, instance)


def stop(lab, instance):
    """The collector keeps running, because it may still have events to deliver."""
    service = lab.services(instance["instanceId"])[0]
    if state(lab, service) is not None:
        docker("stop", "--time", "30", name_of(lab, service), timeout=90)
    if state(lab, service) == "running":
        raise Failure("stop_failed", "The honeypot is still running")


REGISTRY = r"""
import hashlib, json, os, secrets, sys
from pathlib import Path
os.umask(0o027)
request = json.load(sys.stdin)
name, registry = request['id'], Path('/output/sources-dual.json')
credential = Path('/output/honeypots') / f'{name}.conf'
sources = [source for source in json.loads(registry.read_text()) if source['id'] != name]
if request['type']:
    token = secrets.token_urlsafe(32)
    credential.parent.mkdir(exist_ok=True)
    credential.unlink(missing_ok=True)
    credential.write_text(request['template'].replace('cowrie.raw', request['type'] + '.raw').replace('cowrie-lab', name).replace('@TOKEN@', token))
    sources.append({'id': name, 'type': request['type'], 'tokenSha256': hashlib.sha256(token.encode()).hexdigest()})
else:
    credential.unlink(missing_ok=True)
# The backend always reads a complete file.
temporary = registry.with_suffix('.tmp')
temporary.write_text(json.dumps(sources))
os.replace(temporary, registry)
"""


def identity(lab, instance_id, honeypot_type):
    """Give the honeypot's collector its own password, or take it away if the type is None. Only the digest reaches the backend, which reads it when it starts."""
    request = {
        "id": instance_id,
        "type": honeypot_type,
        "template": (lab.infrastructure / "fluent-bit" / "http-output.conf.template").read_text(encoding="utf-8"),
    }
    docker(
        *HELPER,
        "--user",
        "999:999",
        "--mount",
        f"type=bind,source={lab.infrastructure / 'ingestion' / 'secrets'},target=/output",
        PYTHON_IMAGE,
        "-c",
        REGISTRY,
        data=json.dumps(request).encode(),
    )
    if state(lab, lab.backend) == "running":
        # Collectors keep their events meanwhile and send them again.
        docker("restart", "--time", "30", name_of(lab, lab.backend), timeout=90)
        wait_backend(lab, instance_id, honeypot_type is not None)


def wait_backend(lab, instance_id, known):
    source = (
        "const ids=JSON.parse(require('fs').readFileSync(process.env.INGESTION_SOURCES_FILE,'utf8')).map(s=>s.id);"
        "require('net').connect(Number(process.env.PORT),'127.0.0.1').on('connect',()=>{console.log(JSON.stringify(ids));process.exit()}).on('error',()=>process.exit(1))"
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if (
                instance_id in json.loads(docker("exec", name_of(lab, lab.backend), "node", "-e", source, timeout=20))
            ) == known:
                return
        except (RuntimeError, ValueError, subprocess.TimeoutExpired):
            pass
        time.sleep(1)
    raise Failure("start_failed", "The backend that receives events did not start again")


def bind(source, target):
    return {"type": "bind", "source": source, "target": target, "read_only": True, "bind": {"create_host_path": False}}


def define(lab, instance):
    """Write the honeypot's settings and Compose definition. They hold no password."""
    instance_id, kind = instance["instanceId"], instance["honeypotType"]
    base = json.loads(lab.compose("config", "--format", "json"))
    model, collector_model = (base["services"][service] for service in lab.honeypots[f"{kind}-lab"])
    directory, own = lab.instances / instance_id, f"./honeypots/instances/{instance_id}"
    offered = {service["name"] for service in instance["expectedServices"]}
    logs, secret = f"{instance_id}_logs", "./ingestion/secrets"
    if kind == "cowrie":
        settings = (lab.infrastructure / "cowrie" / "cowrie.cfg").read_text(encoding="utf-8")
        (directory / "cowrie.cfg").write_text(
            settings.replace("hostname = cowrie-lab", f"hostname = {instance_id}"), encoding="utf-8", newline="\n"
        )
        names = [f"{instance_id}_etc", f"{instance_id}_state", logs]
        volumes = [
            f"{names[0]}:/cowrie/cowrie-git/etc",
            f"{names[1]}:/cowrie/cowrie-git/var",
            f"{logs}:/cowrie/cowrie-git/var/log/cowrie",
            bind(f"{own}/cowrie.cfg", "/cowrie/cowrie-git/etc/cowrie.cfg"),
            bind("./cowrie/userdb.lab.txt", "/cowrie/cowrie-git/etc/userdb.txt"),
        ]
        reading = [f"{logs}:/cowrie-logs:ro", bind("./fluent-bit/ingestion.conf", "/fluent-bit/etc/ingestion.conf")]
    else:
        settings = json.loads((lab.infrastructure / "opencanary" / "opencanary.conf").read_text(encoding="utf-8"))
        settings.update(
            {"device.node_id": instance_id, **{f"{service}.enabled": service in offered for service in ("http", "ftp")}}
        )
        (directory / "opencanary.conf").write_text(json.dumps(settings, indent=4), encoding="utf-8", newline="\n")
        names, volumes = (
            [logs],
            [f"{logs}:/var/tmp", bind(f"{own}/opencanary.conf", "/etc/opencanaryd/opencanary.conf")],
        )
        reading = [
            f"{logs}:/opencanary-logs:ro",
            bind("./fluent-bit/opencanary-ingestion.conf", "/fluent-bit/etc/opencanary-ingestion.conf"),
        ]
    shared = lambda service: {key: service[key] for key in SHARED if key in service}
    network = {
        key: value
        for key, value in base["networks"][f"{kind}_lab"].items()
        if key in ("driver", "driver_opts", "internal", "enable_ipv6")
    }
    if not network.get("internal"):
        raise Failure("start_failed", "The laboratory's honeypot network is not isolated")
    definition = {
        "services": {
            instance_id: {**shared(model), "hostname": instance_id, "networks": [instance_id], "volumes": volumes},
            f"{instance_id}-collector": {
                **shared(collector_model),
                "networks": ["ingestion_lab"],
                "volumes": [
                    *reading,
                    f"{instance_id}_collector:/home/nonroot",
                    bind(f"{secret}/honeypots/{instance_id}.conf", "/run/ingestion/http-output.conf"),
                    bind(f"{secret}/tls-v2/ca.pem", "/run/ingestion/ca.pem"),
                ],
            },
        },
        "networks": {instance_id: network},
        "volumes": {name: {} for name in [*names, f"{instance_id}_collector"]},
    }
    (directory / "compose.json").write_text(json.dumps(definition, indent=2), encoding="utf-8", newline="\n")


def create(lab, instance):
    instance_id = instance["instanceId"]
    if not INSTANCE_ID.fullmatch(instance_id):
        raise Failure("start_failed", "Unexpected honeypot ID")
    clear_unfinished(lab)
    directory = lab.instances / instance_id
    directory.mkdir(parents=True)
    # Until the honeypot is registered, so that an interrupted creation can be recognized and cleared.
    (directory / "unfinished").touch()
    try:
        define(lab, instance)
        identity(lab, instance_id, instance["honeypotType"])
        start(lab, instance)
    except Exception as error:
        discard(lab, instance_id)
        raise error if isinstance(error, Failure) else Failure("start_failed", str(error)) from error


def clear_unfinished(lab):
    leftover = [path.parent.name for path in lab.instances.glob("*/unfinished")] if lab.instances.is_dir() else []
    if not leftover:
        return
    registered = {honeypot["instanceId"] for honeypot in command(lab, "list")}
    for instance_id in leftover:
        if instance_id in registered:
            (lab.instances / instance_id / "unfinished").unlink()
        elif INSTANCE_ID.fullmatch(instance_id):
            discard(lab, instance_id)


def discard(lab, instance_id):
    """Delete an added honeypot's containers, network, volumes, password and definition. Its stored events stay in the database."""
    if instance_id in lab.honeypots or not INSTANCE_ID.fullmatch(instance_id):
        raise RuntimeError("Only an added honeypot can be deleted")
    mine = ["--filter", f"label=com.docker.compose.project={lab.project}"]
    for service in lab.services(instance_id):
        if (
            found := docker("ps", "-aq", *mine, "--filter", f"label=com.docker.compose.service={service}")
            .decode()
            .split()
        ):
            docker("rm", "--force", *found)
    if (
        found := docker("network", "ls", "-q", *mine, "--filter", f"label=com.docker.compose.network={instance_id}")
        .decode()
        .split()
    ):
        docker("network", "rm", *found)
    for part in ("etc", "state", "logs", "collector"):
        if (
            found := docker(
                "volume", "ls", "-q", *mine, "--filter", f"label=com.docker.compose.volume={instance_id}_{part}"
            )
            .decode()
            .split()
        ):
            docker("volume", "rm", *found)
    identity(lab, instance_id, None)
    shutil.rmtree(lab.instances / instance_id, ignore_errors=True)


DELIVERED = r"""
import json, os, shutil, sqlite3
logs, sizes = '/logs', {}
for name in os.listdir(logs):
    details = os.stat(f'{logs}/{name}')
    if '.json' in name:
        with open(f'{logs}/{name}', 'rb') as file:
            sizes[details.st_ino] = (name, file.read().rfind(b'\n') + 1)
waiting = any(name.endswith('.flb') for _, _, names in os.walk('/state/buffer') for name in names)
for name in os.listdir('/state'):
    if name.startswith('tail.db') and not name.endswith('-shm'):
        shutil.copy(f'/state/{name}', f'/tmp/{name}')
offsets = {}
if os.path.exists('/tmp/tail.db'):
    offsets = dict(sqlite3.connect('/tmp/tail.db').execute('SELECT inode, offset FROM in_tail_files').fetchall())
for inode, (name, size) in sizes.items():
    # Older rotated logs are no longer listed. The current one must be.
    if (inode in offsets or name.endswith('.json')) and offsets.get(inode, 0) < size:
        waiting = True
print(json.dumps(not waiting))
"""


def volume(lab, service, destination):
    mounts = json.loads(docker("inspect", name_of(lab, service), "--format", "{{json .Mounts}}"))
    return next(mount["Name"] for mount in mounts if mount["Type"] == "volume" and mount["Destination"] == destination)


def wait_delivered(lab, instance):
    """Wait until the collector has read the whole log and delivered all of it."""
    _, collector = lab.services(instance["instanceId"])
    if state(lab, collector) is None:
        return
    if state(lab, collector) != "running":
        docker("start", name_of(lab, collector))
    logs = volume(lab, collector, "/cowrie-logs" if instance["honeypotType"] == "cowrie" else "/opencanary-logs")
    positions, deadline, confirmed = volume(lab, collector, "/home/nonroot"), time.monotonic() + DELIVERY_SECONDS, 0
    while time.monotonic() < deadline:
        answer = docker(
            *HELPER,
            "--user",
            "65532:65532",
            "--group-add",
            "999",
            "--group-add",
            "65534",
            "--tmpfs",
            "/tmp:size=32m",
            "--mount",
            f"type=volume,source={logs},target=/logs,readonly,volume-nocopy",
            "--mount",
            f"type=volume,source={positions},target=/state,readonly,volume-nocopy",
            PYTHON_IMAGE,
            "-c",
            DELIVERED,
        )
        # Twice in a row, because text that was just read may not be in the buffer yet.
        confirmed = confirmed + 1 if json.loads(answer) else 0
        if confirmed == 2:
            return
        time.sleep(2)
    raise Failure("events_waiting", "Not all of its events were delivered, so nothing was removed")


def remove(lab, instance):
    instance_id = instance["instanceId"]
    was_running = state(lab, lab.services(instance_id)[0]) == "running"
    stop(lab, instance)
    try:
        wait_delivered(lab, instance)
    except Exception:
        if was_running:
            start(lab, instance)
        raise
    if instance_id in lab.honeypots:
        # Part of the laboratory's definition, so its data stays and `register-lab` brings it back.
        collector = lab.services(instance_id)[1]
        if state(lab, collector) == "running":
            docker("stop", "--time", "30", name_of(lab, collector), timeout=90)
    else:
        discard(lab, instance_id)


def restart(lab, instance):
    stop(lab, instance)
    start(lab, instance)


ACTIONS = {"create": create, "start": start, "stop": stop, "restart": restart, "remove": remove}


def process_operations(lab):
    """Carry out every request that is waiting, one after the other. Returns how many succeeded and failed."""
    done = failed = 0
    while claimed := command(lab, "claim"):
        instance, action = claimed["instance"], claimed["action"]
        print(f"{instance['name']}: {action} ...", flush=True)
        try:
            ACTIONS[action](lab, instance)
        except ERRORS as error:
            reason = error.reason if isinstance(error, Failure) else "failed"
            print(
                f"{instance['name']}: {action} failed ({error if isinstance(error, RuntimeError) else type(error).__name__})",
                file=sys.stderr,
                flush=True,
            )
            command(lab, "finish", claimed["operationId"], reason)
            failed += 1
            continue
        try:
            command(lab, "finish", claimed["operationId"])
        except ERRORS:
            # The result may have been saved all the same, and a registered honeypot must stay.
            if action == "create":
                clear_unfinished(lab)
            raise
        (lab.instances / instance["instanceId"] / "unfinished").unlink(missing_ok=True)
        print(f"{instance['name']}: {action} done", flush=True)
        done += 1
    return done, failed


def wanted(lab):
    """Which services of the honeypots should be running: not those that were stopped or removed on the website."""
    running, idle = [], []
    known = {honeypot["instanceId"]: honeypot for honeypot in command(lab, "list")}
    for instance_id, (honeypot, collector) in lab.everything().items():
        # The laboratory honeypots run even before they are registered; an added one is always registered.
        details = known.get(instance_id, {"removed": instance_id not in lab.honeypots, "stopped": False})
        (idle if details["removed"] else running).append(collector)
        (idle if details["removed"] or details["stopped"] else running).append(honeypot)
    return running, idle


def up(lab):
    """Start the added honeypots as they were."""
    added = {service for instance_id in lab.added() for service in lab.services(instance_id)}
    if services := [service for service in wanted(lab)[0] if service in added]:
        lab.compose("up", "-d", "--no-deps", "--no-build", *services)
    return services


def halt(lab):
    services = [service for instance_id in lab.added() for service in lab.services(instance_id)]
    if services:
        lab.compose("stop", "--timeout", "30", *services)
    return services


def main():
    parser = argparse.ArgumentParser(description="Manage the honeypots that can be controlled on the website.")
    parser.add_argument("action", choices=["list", "process-requests", "up", "stop"])
    action, lab = parser.parse_args().action, Lab()
    if action == "list":
        for honeypot in command(lab, "list"):
            condition = (
                "removed"
                if honeypot["removed"]
                else "stopped on request"
                if honeypot["stopped"]
                else "should be running"
            )
            print(f"{honeypot['instanceId']:<28}{honeypot['name']:<34}{condition}")
    elif action == "process-requests":
        done, failed = process_operations(lab)
        print(f"{done} done, {failed} failed")
        return 1 if failed else 0
    else:
        services = up(lab) if action == "up" else halt(lab)
        print(f"{'Started' if action == 'up' else 'Stopped'}: {', '.join(services) or 'there are no added honeypots'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except ERRORS as error:
        print(f"Failed: {error if isinstance(error, RuntimeError) else type(error).__name__}", file=sys.stderr)
        sys.exit(1)
