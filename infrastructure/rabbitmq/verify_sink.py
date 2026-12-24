"""Verify the live HTTPS sink and inspect without acknowledging application events."""

from pathlib import Path
import hashlib
import json
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "infrastructure" / "rabbitmq"
SECRETS = ROOT / "infrastructure" / "ingestion" / "secrets"
IMAGE = "hia-backend:phase-4"
marker = uuid.uuid4().hex[:20]
raw = json.dumps({"stage": "hia-stage43", "marker": marker}, separators=(",", ":"))
wrong = json.dumps({"stage": "hia-stage43-unauthorized", "marker": marker}, separators=(",", ":"))
digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
common = [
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


subprocess.run(
    [
        *common,
        "--network",
        "hia-cowrie-lab_ingestion_lab",
        *mount(LAB / "verify_http.cjs", "/app/verify_http.cjs"),
        *mount(SECRETS / "http-output.conf", "/run/client/http-output.conf"),
        *mount(SECRETS / "tls-v2" / "ca.pem", "/run/client/ca.pem"),
        "--entrypoint",
        "node",
        IMAGE,
        "/app/verify_http.cjs",
        marker,
    ],
    check=True,
)
request = {
    "expected": [{"sourceId": "cowrie-lab", "sourceType": "cowrie", "sha256": digest(raw)}],
    "forbidden": [digest(wrong)],
}
subprocess.run(
    [
        *common,
        "--network",
        "hia-cowrie-lab_messaging_lab",
        *mount(LAB / "inspect_queue.cjs", "/app/inspect_queue.cjs"),
        *mount(LAB / "secrets" / "hia-inspect.password", "/run/inspector/password"),
        "--entrypoint",
        "node",
        IMAGE,
        "/app/inspect_queue.cjs",
    ],
    input=json.dumps(request).encode(),
    check=True,
)
