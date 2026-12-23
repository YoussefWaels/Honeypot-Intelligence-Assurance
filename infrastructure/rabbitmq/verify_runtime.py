"""Exercise broker authentication and persistence using only a unique temporary queue."""

from pathlib import Path
import json
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "infrastructure" / "rabbitmq"
COMPOSE = ["compose", "-f", str(ROOT / "infrastructure" / "compose.yaml"), "--profile", "messaging"]


def docker(*args):
    subprocess.run(["docker", *map(str, args)], check=True)


def client(phase, identifier):
    docker(
        "run",
        "--rm",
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
        "--mount",
        f"type=bind,source={ROOT / 'backend' / 'node_modules'},target=/work/node_modules,readonly",
        "--mount",
        f"type=bind,source={LAB / 'verify.cjs'},target=/work/verify.cjs,readonly",
        "--mount",
        f"type=bind,source={LAB / 'secrets'},target=/run/credentials,readonly",
        "--entrypoint",
        "node",
        "hia-backend:phase-4",
        "/work/verify.cjs",
        phase,
        identifier,
    )


if __name__ == "__main__":
    identifier = uuid.uuid4().hex[:20]
    try:
        docker(*COMPOSE, "up", "-d", "--no-deps", "--wait", "--wait-timeout", "120", "rabbitmq")
        client("publish", identifier)
        docker(*COMPOSE, "restart", "rabbitmq")
        docker(*COMPOSE, "up", "-d", "--no-deps", "--wait", "--wait-timeout", "120", "rabbitmq")
        client("recover", identifier)
    except Exception:
        print(f"Verification failed; synthetic test resource identifier: {identifier}", file=sys.stderr)
        raise
