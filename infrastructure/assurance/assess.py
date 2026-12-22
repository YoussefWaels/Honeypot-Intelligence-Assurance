"""Assess one registered laboratory honeypot: python infrastructure/assurance/assess.py cowrie-lab

Runs on the Docker host. It writes an allowlisted snapshot of container settings, then probes the honeypot and
sends it one harmless marked interaction from short-lived containers on the honeypot's own network. Both are
recorded as test activity first. It compares the honeypot's log with stored events by hash and stores the results.
No container receives Docker access. The temporary files are removed afterwards.
"""

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path(__file__).resolve().parent / "runtime"
IMAGE = "hia-backend:phase-4"
CLIENT_IMAGE = "cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284"
# The one service of each honeypot type that the controlled interaction uses.
INTERACTION_SERVICE = {"cowrie": "ssh", "opencanary": "http"}
MAX_GAP_HOURS = 168
MAX_PROBE_BYTES = 64 * 1024
# Collection evidence worth showing without --json.
SUMMARY = ("steps", "lastConfirmedStep", "normalizedAfterMs", "comparedFrom", "comparedTo", "notAssessedPeriods", "loggedEvents", "matchedEvents",
           "possiblyMissing", "duplicates", "inTransit", "quarantinedAllHoneypots", "processing")
# Environment variables, commands and labels are never requested from Docker.
INSPECT = ('{"name":{{json .Name}},"state":{{json .State}},"restarts":{{.RestartCount}},"user":{{json .Config.User}},'
           '"host":{{json .HostConfig}},"mounts":{{json .Mounts}},"networks":{{json .NetworkSettings.Networks}},'
           '"ports":{{json .NetworkSettings.Ports}}}')
SYSTEM_PATHS = ("/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/home", "/var", "/run", "/usr", "/lib", "/bin", "/sbin",
                "c:/windows", "c:/users", "c:/program files", "c:/programdata")


def docker(*arguments, data=None, timeout=60):
    result = subprocess.run(["docker", *arguments], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"docker {arguments[0]} failed")
    return result.stdout


@dataclass(frozen=True)
class Lab:
    project: str = "hia-cowrie-lab"
    honeypots: dict = field(default_factory=lambda: {"cowrie-lab": ("cowrie", "fluent-bit-ingestion"),
                                                     "opencanary-lab": ("opencanary", "fluent-bit-opencanary-ingestion")})
    backend: str = "backend-ingestion"
    worker: str = "raw-event-worker"

    def command(self, *arguments, directory=None):
        """Run the assurance command with the worker's restricted roles; its running container is not touched."""
        mount = ["--volume", f"{directory}:/run/assurance:ro"] if directory else []
        return subprocess.run(["docker", "compose", "-f", str(ROOT / "infrastructure" / "compose.yaml"), "--profile", "worker",
                               "run", "--rm", "--no-deps", "-T", *mount, "--entrypoint", "node", self.worker,
                               "dist/modules/assurance/cli.js", *arguments], capture_output=True, timeout=300)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def classify(source, destination):
    """Describe a bind mount without revealing host paths outside the repository."""
    path = source.replace("\\", "/")
    path = re.sub(r"^(?:/run/desktop/mnt/host|/host_mnt)/([a-zA-Z])(?=/|$)", r"\1:", path)
    if any(re.search(r"docker(\.sock|_engine)", value) for value in (path, destination)):
        return "docker-socket", None
    root = ROOT.as_posix()
    if path.lower() == root.lower() or path.lower().startswith(root.lower() + "/"):
        return "repository", path[len(root) + 1:] or "."
    normalized = path.rstrip("/").lower()
    if re.fullmatch(r"([a-z]:)?", normalized) or any(normalized == p or normalized.startswith(p + "/") for p in SYSTEM_PATHS):
        return "system", None
    return "host", None


def container(project, service):
    ids = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}", "--filter",
                 f"label=com.docker.compose.service={service}", "--filter", "label=com.docker.compose.oneoff=False").decode().split()
    if not ids:
        return None
    if len(ids) > 1:
        raise RuntimeError(f"expected one {service} container")
    raw = json.loads(docker("inspect", ids[0], "--format", INSPECT))
    host, state = raw["host"], raw["state"]
    mounts = []
    for mount in raw["mounts"] or []:
        if mount["Type"] == "volume":
            kind, source = "volume", mount.get("Name")
        elif mount["Type"] == "bind":
            kind, source = classify(mount["Source"], mount["Destination"])
        else:
            kind, source = "other", None
        mounts.append({"type": mount["Type"], "destination": mount["Destination"], "writable": mount["RW"], "kind": kind, "source": source})
    # Configured bindings are included because they take effect whenever the container starts.
    published = {(port, b.get("HostIp") or "", b.get("HostPort") or "")
                 for ports in (host.get("PortBindings"), raw["ports"]) for port, bindings in (ports or {}).items() for b in bindings or []}
    return {
        "name": raw["name"].lstrip("/"), "status": state["Status"], "health": (state.get("Health") or {}).get("Status"),
        "restartCount": raw["restarts"], "oomKilled": state["OOMKilled"], "startedAt": state["StartedAt"], "user": raw["user"] or "",
        "privileged": host["Privileged"], "capAdd": host.get("CapAdd") or [], "capDrop": host.get("CapDrop") or [],
        "noNewPrivileges": any(o in ("no-new-privileges", "no-new-privileges:true") for o in host.get("SecurityOpt") or []),
        "readOnlyRootFilesystem": host["ReadonlyRootfs"], "networkMode": host["NetworkMode"], "pidMode": host.get("PidMode") or "",
        "publishAllPorts": host["PublishAllPorts"], "deviceCount": len(host.get("Devices") or []) + len(host.get("DeviceRequests") or []),
        "publishedPorts": [{"containerPort": p, "hostIp": ip, "hostPort": hp} for p, ip, hp in sorted(published)],
        "networks": sorted(raw["networks"] or {}), "mounts": mounts,
        "memoryBytes": host.get("Memory") or 0, "nanoCpus": host.get("NanoCpus") or 0, "pidsLimit": host.get("PidsLimit") or 0,
    }


def ask(details, source):
    """Run one fixed, read-only query in a running container; None if it cannot be answered."""
    if not details or details["status"] != "running":
        return None
    try:
        return json.loads(docker("exec", details["name"], "node", "-e", source, timeout=30))
    except (RuntimeError, ValueError, subprocess.TimeoutExpired):
        return None


def snapshot(lab, instance_id):
    captured = now()
    honeypot, collector = lab.honeypots[instance_id]
    found = {role: container(lab.project, service) for role, service in (
        ("honeypot", honeypot), ("collector", collector), ("backend", lab.backend), ("worker", lab.worker),
        ("postgres", "postgres"), ("rabbitmq", "rabbitmq"))}
    networks = {}
    for name in found["honeypot"]["networks"] if found["honeypot"] else []:
        if name in ("host", "none"):
            continue
        raw = json.loads(docker("network", "inspect", name, "--format", '{"internal":{{json .Internal}},"containers":{{json .Containers}}}'))
        networks[name] = {"internal": raw["internal"], "members": sorted(c["Name"] for c in (raw["containers"] or {}).values())}
    worker = ask(found["worker"], "Promise.all(['ready','analysis'].map(p=>fetch('http://127.0.0.1:3001/'+p).then(r=>r.json())))"
                                  ".then(([r,a])=>console.log(JSON.stringify({worker:String(r.worker),database:String(r.database),analysis:String(a.analysis)})))")
    # Only IDs and types leave the backend container; token digests stay inside it.
    sources = ask(found["backend"], "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(process.env.INGESTION_SOURCES_FILE,'utf8'))"
                                    ".map(({id,type})=>({id,type}))))")
    return {"version": 1, "capturedAt": captured, "instanceId": instance_id, "containers": found, "networks": networks,
            "workerStatus": worker, "sources": sources}


def isolated(network, image, *arguments, memory="96m", cpus="0.25", user="1000:1000"):
    """Arguments for a short-lived container without credentials, writable storage or privileges."""
    return ["run", "--rm", "-i", "--pull", "never", "--network", network, "--user", user, "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--memory", memory, "--memory-swap", memory, "--cpus", cpus, "--pids-limit", "32",
            "--label", "hia.assurance=probe", *arguments[:-1], image, *arguments[-1]]


def command(lab, *arguments):
    result = lab.command(*arguments)
    if result.returncode:
        raise RuntimeError(f"assurance command {arguments[0]} failed")
    return json.loads(result.stdout)


def probe(lab, instance, assessment_id):
    """Check ports from a container on the honeypot's network. It connects only after its address is labelled."""
    network = f"{lab.project}_{instance['connection']['network']}"
    process = subprocess.Popen(["docker", *isolated(network, IMAGE, "--entrypoint", "node", ["dist/modules/assurance/probe.js"])],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    timer = threading.Timer(90, process.kill)
    timer.start()
    try:
        address = json.loads(process.stdout.readline())["probeAddress"]
        command(lab, "label-probe", assessment_id, address)
        output, _ = process.communicate(json.dumps(instance).encode())
    finally:
        timer.cancel()
        # Closing its input ends a probe that was never told what to connect to.
        if not process.stdin.closed:
            process.stdin.close()
        process.stdout.close()
        process.wait(30)
    if process.returncode or len(output) > MAX_PROBE_BYTES:
        raise RuntimeError("probe failed")
    result = json.loads(output)
    if result["probeAddress"] != address:
        raise RuntimeError("probe address changed")
    return result


def interact(lab, instance, activity):
    """Send the one marked interaction; its label is already stored."""
    name = INTERACTION_SERVICE[instance["honeypotType"]]
    port = next(s["port"] for s in instance["expectedServices"] if s["name"] == name)
    script = Path(__file__).resolve().parent / "interaction.py"
    settings = {"service": name, "host": instance["connection"]["host"], "port": port, "marker": activity["marker"]}
    return json.loads(docker(*isolated(
        f"{lab.project}_{instance['connection']['network']}", CLIENT_IMAGE, "--mount", f"type=bind,source={script},target=/lab/interaction.py,readonly",
        # The image declares these as volumes; empty read-only mounts avoid leaving anonymous ones behind.
        "--tmpfs", "/cowrie/cowrie-git/etc:ro,size=1m", "--tmpfs", "/cowrie/cowrie-git/var:ro,size=1m",
        "--entrypoint", "/cowrie/cowrie-env/bin/python3", ["/lab/interaction.py"], memory="128m", cpus="0.5", user="999:999"),
        data=json.dumps(settings).encode(), timeout=60))


def honeypot_log(instance, containers, marker, since):
    """Hash the honeypot's log and the collector's undelivered records, using the collector's own read access."""
    honeypot, collector = containers["honeypot"], containers["collector"]
    if not honeypot or not collector:
        raise RuntimeError("honeypot or collector container is missing")
    volumes = {m["source"] for m in honeypot["mounts"] if m["kind"] == "volume"}
    logs = next(m["source"] for m in collector["mounts"] if m["kind"] == "volume" and m["source"] in volumes)
    state = next(m["source"] for m in collector["mounts"] if m["kind"] == "volume" and m["destination"] == "/home/nonroot")
    request = {"honeypotType": instance["honeypotType"], "from": since, "marker": marker}
    return json.loads(docker(*isolated(
        "none", IMAGE, "--group-add", "999", "--group-add", "65534", "--mount", f"type=volume,source={logs},target=/logs,readonly,volume-nocopy",
        "--mount", f"type=volume,source={state},target=/state,readonly,volume-nocopy", "--entrypoint", "node", ["dist/modules/assurance/log-reader.js"],
        memory="256m", user="65532:65532"), data=json.dumps(request).encode(), timeout=120))


def deliveries(collector, since):
    """Count the collector's own delivery messages. Other log text is discarded."""
    result = subprocess.run(["docker", "logs", "--timestamps", "--since", since, collector["name"]], capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError("collector log unavailable")
    found = re.findall(rb"^(\S+?)(?:\.(\d{3})\d*)?Z .*\[output:http:[^\]]*\] .*HTTP status=(\d{3})", result.stdout + b"\n" + result.stderr, re.MULTILINE)
    accepted = sorted(f"{seconds.decode()}.{(ms or b'000').decode()}Z" for seconds, ms, status in found if status.startswith(b"2"))
    return {"accepted": len(accepted), "failed": len(found) - len(accepted), "lastAcceptedAt": accepted[-1] if accepted else None}


def attempt(name, action):
    """A part that cannot be collected makes only the checks that need it Not Assessed."""
    try:
        return action()
    except (RuntimeError, ValueError, KeyError, TypeError, StopIteration, OSError, subprocess.TimeoutExpired) as error:
        print(f"Warning: {name} unavailable ({type(error).__name__}); dependent checks will be Not Assessed.", file=sys.stderr)
        return None


def collection(lab, instance, assessment_id, containers, hours):
    activity = attempt("test activity label", lambda: command(lab, "label-interaction", assessment_id))
    # Nothing is sent unless its label is stored.
    sent = attempt("controlled interaction", lambda: interact(lab, instance, activity)) if activity else None
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    log = attempt("honeypot log", lambda: honeypot_log(instance, containers, activity["marker"] if sent else None, since))
    delivered = attempt("collector log", lambda: deliveries(containers["collector"], sent["sentAt"])) if sent else None
    return {"version": 1, "instanceId": instance["instanceId"], "assessmentId": assessment_id, "endedAt": now(),
            "activityId": activity["activityId"] if activity else None, "interaction": sent, "log": log, "deliveries": delivered}


def collect(lab, instance, directory, assessment_id, hours):
    """Write whatever can be collected."""
    current = attempt("snapshot", lambda: snapshot(lab, instance["instanceId"]))
    containers = current["containers"] if current else {"honeypot": None, "collector": None}
    for name, value in (("snapshot", current), ("probe", attempt("probe", lambda: probe(lab, instance, assessment_id))),
                        ("collection", collection(lab, instance, assessment_id, containers, hours))):
        if value is not None:
            (directory / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")


def assess(lab, instance_id, hours=6, collected=lambda directory: None):
    if instance_id not in lab.honeypots:
        raise RuntimeError("Instance is not part of this laboratory deployment")
    started = lab.command("begin", instance_id)
    if started.returncode:
        raise RuntimeError("Cannot start the assessment. Check that the instance is registered, PostgreSQL is running and the backend image is current.")
    started = json.loads(started.stdout)
    RUNTIME.mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=f"{instance_id}-", dir=RUNTIME))
    try:
        directory.chmod(0o755)
        collect(lab, started["instance"], directory, started["assessmentId"], hours)
        collected(directory)
        result = lab.command("run", started["assessmentId"], directory=directory)
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    if not result.stdout.strip():
        raise RuntimeError("Assessment failed. Check PostgreSQL and the backend image.")
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description="Assess one registered laboratory honeypot.")
    parser.add_argument("instance_id")
    parser.add_argument("--json", action="store_true", help="print the stored assessment as JSON")
    parser.add_argument("--hours", type=int, default=6, help="period compared for collection gaps (default 6)")
    options = parser.parse_args()
    if not 1 <= options.hours <= MAX_GAP_HOURS:
        parser.error(f"--hours must be from 1 to {MAX_GAP_HOURS}")
    assessment = assess(Lab(), options.instance_id, options.hours)
    if options.json:
        print(json.dumps(assessment, indent=2))
    else:
        print(f"{assessment['instanceId']}  {assessment['state']}  overall: {assessment['overallResult'] or 'none'}\n")
        for check in assessment["checks"]:
            print(f"{check['status']:<13} {check['checkId']}")
            for finding in check["evidence"].get("findings", [check["evidence"]["reason"]] if check["status"] == "Not Assessed" else []):
                print(f"{'':<14}{finding}")
            if check["checkId"] in ("pipeline.event-collection", "pipeline.collection-gaps"):
                for key in SUMMARY:
                    if key in check["evidence"]:
                        value = check["evidence"][key]
                        print(f"{'':<14}{key}: {'; '.join(value) if isinstance(value, list) else value}")
            if check["recommendation"]:
                print(f"{'':<14}-> {check['recommendation']}")
        print(f"\nAssessment ID: {assessment['assessmentId']}")
    return 0 if assessment["state"] == "completed" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"Assessment failed: {error if isinstance(error, RuntimeError) else type(error).__name__}", file=sys.stderr)
        sys.exit(1)
