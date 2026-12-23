"""Verify broker outage, collector retry, recovery and production-format persistence."""

from pathlib import Path
from collections import Counter
import hashlib
import importlib.util
import json
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "infrastructure" / "rabbitmq"
SECRETS = ROOT / "infrastructure" / "ingestion" / "secrets"
sys.path.insert(0, str(ROOT / "infrastructure" / "ingestion"))
import verify_pipeline as pipeline

spec = importlib.util.spec_from_file_location(
    "canary_verifier", ROOT / "infrastructure" / "opencanary" / "verify_runtime.py"
)
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)
IMAGE = "hia-backend:phase-4"
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infrastructure" / "compose.yaml"), "--profile", "messaging"]
COMMON = [
    "docker",
    "run",
    "--rm",
    "-i",
    "--pull",
    "never",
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
]


def mount(source, target):
    return ["--mount", f"type=bind,source={source},target={target},readonly"]


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=120, **kwargs)


def retries(name):
    result = subprocess.run(["docker", "logs", name], capture_output=True, check=True, timeout=30)
    return sum(
        b"failed to flush chunk" in line and b"retry" in line for line in (result.stdout + result.stderr).splitlines()
    )


def inspect(request):
    args = [
        *COMMON,
        "--network",
        "hia-cowrie-lab_messaging_lab",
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
            raise RuntimeError("Timed out waiting for expected queued event fingerprints")
        time.sleep(2)


cowrie = pipeline.container_details()
canary_container = canary.inspect_container()
cowrie_before = pipeline.source_rows(cowrie["Id"])
canary_before = canary.read_events(canary_container["Id"])
collectors = ["hia-cowrie-lab-fluent-bit-ingestion-1", "hia-cowrie-lab-fluent-bit-opencanary-ingestion-1"]
previous = {name: retries(name) for name in collectors}
marker = uuid.uuid4().hex[:20]
paused = False
try:
    run(["docker", "pause", "hia-cowrie-lab-rabbitmq-1"])
    paused = True
    run(
        [
            *COMMON,
            "--network",
            "hia-cowrie-lab_ingestion_lab",
            *mount(LAB / "verify_outage.cjs", "/app/verify_outage.cjs"),
            *mount(SECRETS / "http-output.conf", "/run/client/http-output.conf"),
            *mount(SECRETS / "tls-v2" / "ca.pem", "/run/client/ca.pem"),
            "--entrypoint",
            "node",
            IMAGE,
            "/app/verify_outage.cjs",
            marker,
        ]
    )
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
        raise RuntimeError("OpenCanary history changed during test")
    rows = {
        "cowrie-lab": cowrie_after[len(cowrie_before) :],
        "opencanary-lab": [row.rstrip(b"\n") for row in canary_after[len(canary_before) :]],
    }
    if len(rows["cowrie-lab"]) != 2 or len(rows["opencanary-lab"]) != 4:
        raise RuntimeError("Unexpected source event count")
    deadline = time.monotonic() + 20
    while any(retries(name) <= previous[name] for name in collectors):
        if time.monotonic() >= deadline:
            raise RuntimeError("Collector retry not observed")
        time.sleep(1)
    print("Both collectors recorded a retry during broker outage.", flush=True)
finally:
    if paused:
        run(["docker", "unpause", "hia-cowrie-lab-rabbitmq-1"])
expected = [
    {
        "sourceId": source,
        "sourceType": "cowrie" if source == "cowrie-lab" else "opencanary",
        "sha256": hashlib.sha256(row).hexdigest(),
    }
    for source, lines in rows.items()
    for row in lines
]
request = {"expected": expected}
await_events(request)
print("Both collectors recovered fresh source fingerprints after broker recovery.", flush=True)
run([*COMPOSE, "restart", "rabbitmq"])
run([*COMPOSE, "up", "-d", "--no-deps", "--wait", "--wait-timeout", "120", "rabbitmq"])
await_events(request)
print("Production-format persistent envelopes survived controlled RabbitMQ restart.", flush=True)
