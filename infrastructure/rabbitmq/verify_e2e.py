"""Verify fresh real honeypot events reach and survive in the durable queue."""

from pathlib import Path
import hashlib
import argparse
import importlib.util
import json
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "infrastructure" / "rabbitmq"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--no-restart", action="store_true", help="Verify live delivery without restarting RabbitMQ")
options = parser.parse_args()
sys.path.insert(0, str(ROOT / "infrastructure" / "ingestion"))
import verify_pipeline as pipeline

spec = importlib.util.spec_from_file_location(
    "canary_verifier", ROOT / "infrastructure" / "opencanary" / "verify_runtime.py"
)
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)
IMAGE = "hia-backend:phase-4"
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infrastructure" / "compose.yaml"), "--profile", "messaging"]
NAMES = [
    "hia-cowrie-lab-cowrie-1",
    "hia-cowrie-lab-opencanary-1",
    "hia-cowrie-lab-fluent-bit-ingestion-1",
    "hia-cowrie-lab-fluent-bit-opencanary-ingestion-1",
    "hia-cowrie-lab-backend-ingestion-1",
    "hia-cowrie-lab-rabbitmq-1",
]


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=120, **kwargs)


def snapshot():
    instances = json.loads(run(["docker", "inspect", *NAMES], capture_output=True).stdout)
    return {
        c["Name"]: (c["Id"], sorted((m["Name"], m["Destination"]) for m in c["Mounts"] if m["Type"] == "volume"))
        for c in instances
    }


def mount(source, target):
    return ["--mount", f"type=bind,source={source},target={target},readonly"]


def inspect(request):
    args = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull",
        "never",
        "--network",
        "hia-cowrie-lab_messaging_lab",
        "--user",
        "1000:1000",
        "--group-add",
        "999",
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
        "0.25",
        "--pids-limit",
        "64",
        *mount(LAB / "inspect_queue.cjs", "/app/inspect_queue.cjs"),
        *mount(LAB / "secrets" / "hia-inspect.password", "/run/inspector/password"),
        "--entrypoint",
        "node",
        IMAGE,
        "/app/inspect_queue.cjs",
    ]
    return subprocess.run(args, input=json.dumps(request).encode(), capture_output=True, timeout=60)


def await_events(request):
    deadline = time.monotonic() + 90
    while True:
        result = inspect(request)
        if result.returncode == 0:
            print(result.stdout.decode().strip(), flush=True)
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("Fresh queued fingerprints were not all found")
        time.sleep(2)


before = snapshot()
cowrie = pipeline.container_details()
canary_container = canary.inspect_container()
cowrie_before = pipeline.source_rows(cowrie["Id"])
canary_before = canary.read_events(canary_container["Id"])
cowrie_net = "hia-cowrie-lab_cowrie_lab"
canary_net = "hia-cowrie-lab_opencanary_lab"
pipeline.harmless_connection(
    cowrie["Config"]["Image"], cowrie_net, cowrie["NetworkSettings"]["Networks"][cowrie_net]["IPAddress"]
)
cowrie_after, _ = pipeline.wait_for_connection(cowrie["Id"], cowrie_before)
canary.run_client(
    canary_container["Config"]["Image"],
    canary_net,
    canary_container["NetworkSettings"]["Networks"][canary_net]["IPAddress"],
    uuid.uuid4().hex[:12],
)
canary_after = canary.read_events(canary_container["Id"])
if canary_after[: len(canary_before)] != canary_before:
    raise RuntimeError("OpenCanary log changed or rotated")
rows = {
    "cowrie-lab": cowrie_after[len(cowrie_before) :],
    "opencanary-lab": [row.rstrip(b"\n") for row in canary_after[len(canary_before) :]],
}
if len(rows["cowrie-lab"]) != 2 or len(rows["opencanary-lab"]) != 4:
    raise RuntimeError("Unexpected source event count")
request = {
    "expected": [
        {
            "sourceId": source,
            "sourceType": "cowrie" if source == "cowrie-lab" else "opencanary",
            "sha256": hashlib.sha256(row).hexdigest(),
        }
        for source, lines in rows.items()
        for row in lines
    ]
}
await_events(request)
print(
    "Fresh Cowrie (2) and OpenCanary (4) fingerprints matched queued envelopes with authenticated attribution.",
    flush=True,
)
if not options.no_restart:
    run([*COMPOSE, "restart", "rabbitmq"])
    run([*COMPOSE, "up", "-d", "--no-deps", "--wait", "--wait-timeout", "120", "rabbitmq"])
    await_events(request)
if snapshot() != before:
    raise RuntimeError("Container identity or named volume mounts changed")
print(
    ("Fresh envelopes survived restart; " if not options.no_restart else "Live delivery verified; ")
    + "all service container identities and named volume mounts were preserved.",
    flush=True,
)
