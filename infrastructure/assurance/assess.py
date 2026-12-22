"""Assess one registered laboratory honeypot: python infrastructure/assurance/assess.py cowrie-lab

Runs on the Docker host. It only reads container settings, writes an allowlisted snapshot, probes the
honeypot from a short-lived container on the honeypot's own network, and starts the assessment command.
No container receives Docker access. The temporary files are removed afterwards.
"""

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path(__file__).resolve().parent / "runtime"
IMAGE = "hia-backend:phase-4"
MAX_PROBE_BYTES = 64 * 1024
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


def probe(lab, instance):
    """Probe from a container attached only to the honeypot network, without credentials or mounts."""
    network = f"{lab.project}_{instance['connection']['network']}"
    output = docker("run", "--rm", "-i", "--pull", "never", "--network", network, "--user", "1000:1000", "--read-only",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "96m", "--memory-swap", "96m",
                    "--cpus", "0.25", "--pids-limit", "32", "--label", "hia.assurance=probe",
                    "--entrypoint", "node", IMAGE, "dist/modules/assurance/probe.js", data=json.dumps(instance).encode(), timeout=90)
    if len(output) > MAX_PROBE_BYTES:
        raise RuntimeError("probe output is too large")
    return json.loads(output)


def collect(lab, instance, directory):
    """Write whatever can be collected. A missing file makes the dependent checks Not Assessed."""
    for name, action in (("snapshot", lambda: snapshot(lab, instance["instanceId"])), ("probe", lambda: probe(lab, instance))):
        try:
            (directory / f"{name}.json").write_text(json.dumps(action()), encoding="utf-8")
        except (RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
            print(f"Warning: {name} unavailable ({type(error).__name__}); dependent checks will be Not Assessed.", file=sys.stderr)


def assess(lab, instance_id):
    listed = lab.command("list")
    if listed.returncode:
        raise RuntimeError("Cannot read the instance registry. Check PostgreSQL and the backend image.")
    instance = next((i for i in json.loads(listed.stdout) if i["instanceId"] == instance_id), None)
    if not instance:
        raise RuntimeError("Instance is not registered")
    if instance_id not in lab.honeypots:
        raise RuntimeError("Instance is not part of this laboratory deployment")
    RUNTIME.mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=f"{instance_id}-", dir=RUNTIME))
    try:
        directory.chmod(0o755)
        collect(lab, instance, directory)
        result = lab.command("assess", instance_id, directory=directory)
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    if not result.stdout.strip():
        raise RuntimeError("Assessment failed. Check PostgreSQL and the backend image.")
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description="Assess one registered laboratory honeypot.")
    parser.add_argument("instance_id")
    parser.add_argument("--json", action="store_true", help="print the stored assessment as JSON")
    options = parser.parse_args()
    assessment = assess(Lab(), options.instance_id)
    if options.json:
        print(json.dumps(assessment, indent=2))
    else:
        print(f"{assessment['instanceId']}  {assessment['state']}  overall: {assessment['overallResult'] or 'none'}\n")
        for check in assessment["checks"]:
            print(f"{check['status']:<13} {check['checkId']}")
            for finding in check["evidence"].get("findings", [check["evidence"]["reason"]] if check["status"] == "Not Assessed" else []):
                print(f"{'':<14}{finding}")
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
