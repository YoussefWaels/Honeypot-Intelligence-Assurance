"""Exercise large HTTPS and Fluent Bit batches against a disposable broker topology."""

from pathlib import Path
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "infrastructure" / "rabbitmq"
INGESTION = ROOT / "infrastructure" / "ingestion"
SECRETS = INGESTION / "secrets"
RUNTIME = INGESTION / "runtime"
IMAGE = "hia-backend:phase-4"
FLUENT = "fluent/fluent-bit:5.2.2@sha256:eea52a2acac36efb36a1c19b14adce3b739ac2fe75aaa1a2cb6947a314db4caa"
identifier = uuid.uuid4().hex[:20]
stress_size = "--stress-size" in sys.argv
collector_records = 200 if stress_size else 1800
network = "hia-batch-test-" + identifier
server = "hia-batch-server-" + identifier
collector = "hia-batch-collector-" + identifier
inspector = "hia-batch-inspector-" + identifier
queue = "hia.verify." + identifier
created_network = False
created_server = False
created_collector = False
success = False


def docker(*args, capture=False, timeout=90, check=True):
    return subprocess.run(["docker", *map(str, args)], check=check, capture_output=capture, timeout=timeout)


def mount(source, target):
    return ["--mount", f"type=bind,source={source},target={target},readonly"]


def queue_count():
    result = docker(
        "exec",
        "hia-cowrie-lab-rabbitmq-1",
        "rabbitmqctl",
        "-q",
        "list_queues",
        "-p",
        "hia",
        "name",
        "messages_ready",
        capture=True,
    )
    for row in result.stdout.decode().splitlines():
        columns = row.split()
        if len(columns) == 2 and columns[0] == queue:
            return int(columns[1])
    return None


def logs(name):
    result = docker("logs", name, capture=True, check=False)
    return (result.stdout + result.stderr).decode(errors="replace")


RUNTIME.mkdir(parents=True, exist_ok=True)
try:
    with tempfile.TemporaryDirectory(prefix="batch-test-", dir=RUNTIME) as directory:
        temp = Path(directory)
        token = secrets.token_urlsafe(32)
        (temp / "sources.json").write_text(
            json.dumps(
                [{"id": "batch-test", "type": "cowrie", "tokenSha256": hashlib.sha256(token.encode()).hexdigest()}]
            ),
            encoding="utf8",
        )
        (temp / "client.json").write_text(json.dumps({"user": "batch-test", "token": token}), encoding="utf8")
        source = temp / "events.json"
        with source.open("w", encoding="utf8", newline="\n") as file:
            for i in range(collector_records):
                padding = ('"\\' * 12000) if stress_size else 'synthetic " \\ café\n' * 4
                file.write(
                    json.dumps({"stage": "collector-batch-test", "index": i, "padding": padding}, ensure_ascii=False)
                    + "\n"
                )
        config = f"""[SERVICE]
    Flush 1
    Log_Level info
[INPUT]
    Name tail
    Tag batch.test
    Path /run/test/events.json
    Key raw_event
    Read_From_Head On
    Refresh_Interval 1
    Static_Batch_Size 1M
    Event_Batch_Size 1M
    Buffer_Max_Size 262144
[OUTPUT]
    Name http
    Match batch.test
    Host backend-ingestion
    Port 8443
    URI /api/v1/ingestion/events
    HTTP_Method POST
    Format json
    Json_Date_Key false
    HTTP_User batch-test
    HTTP_Passwd {token}
    TLS On
    TLS.Verify On
    TLS.Verify_Hostname On
    TLS.CA_File /run/test/ca.pem
    HTTP.Response_Timeout 75s
    Retry_Limit 10
    Log_Response_Payload Off
"""
        (temp / "fluent.conf").write_text(config, encoding="utf8")
        docker(
            "network",
            "create",
            "--internal",
            "--driver",
            "bridge",
            "--opt",
            "com.docker.network.bridge.gateway_mode_ipv4=isolated",
            network,
            capture=True,
        )
        created_network = True
        docker(
            "run",
            "-d",
            "--rm",
            "--pull",
            "never",
            "--name",
            server,
            "--network",
            network,
            "--network-alias",
            "backend-ingestion",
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
            "256m",
            "--memory-swap",
            "256m",
            "--cpus",
            "0.5",
            "--pids-limit",
            "64",
            "-e",
            "HIA_TEST_ID=" + identifier,
            "-e",
            "HIA_TEST_RESET=" + ("1" if "--network-failure" in sys.argv else "0"),
            *mount(LAB / "verify_batch_server.mjs", "/app/verify_batch_server.mjs"),
            *mount(temp / "sources.json", "/run/test/sources.json"),
            *mount(LAB / "secrets" / "hia-verify.password", "/run/test/rabbit-password"),
            *mount(SECRETS / "tls-v2" / "server.pem", "/run/test/server.pem"),
            *mount(SECRETS / "tls-v2" / "server-key.pem", "/run/test/server-key.pem"),
            "--entrypoint",
            "node",
            IMAGE,
            "/app/verify_batch_server.mjs",
            capture=True,
        )
        created_server = True
        docker("network", "connect", "hia-cowrie-lab_messaging_lab", server)
        deadline = time.monotonic() + 60
        while queue_count() is None:
            if time.monotonic() > deadline:
                raise RuntimeError("Temporary publisher failed to declare its test queue")
            time.sleep(1)
        docker(
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            network,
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
            "--cpus",
            "0.25",
            *mount(LAB / "verify_batch_client.cjs", "/app/verify_batch_client.cjs"),
            *mount(temp / "client.json", "/run/test/client.json"),
            *mount(SECRETS / "tls-v2" / "ca.pem", "/run/test/ca.pem"),
            "--entrypoint",
            "node",
            IMAGE,
            "/app/verify_batch_client.cjs",
        )
        docker(
            "run",
            "-d",
            "--rm",
            "--pull",
            "never",
            "--name",
            collector,
            "--network",
            network,
            "--user",
            "65532:65532",
            "--group-add",
            "999",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "128m",
            "--cpus",
            "0.25",
            *mount(temp / "fluent.conf", "/run/test/fluent.conf"),
            *mount(source, "/run/test/events.json"),
            *mount(SECRETS / "tls-v2" / "ca.pem", "/run/test/ca.pem"),
            FLUENT,
            "-c",
            "/run/test/fluent.conf",
            capture=True,
        )
        created_collector = True
        deadline = time.monotonic() + 110
        while True:
            batches = [
                (int(a), int(b), int(c))
                for a, b, c in re.findall(r"BATCH records=(\d+) bytes=(\d+) status=(\d+)", logs(server))
            ]
            received = sum(n for n, _, status in batches if status == 200)
            if any(status != 200 for _, _, status in batches):
                raise RuntimeError("Test collector received a non-success response")
            if received >= 900 + collector_records:
                break
            if time.monotonic() > deadline:
                raise RuntimeError(f"Test collector did not deliver all records; confirmed={received}")
            time.sleep(1)
        count = queue_count()
        if count != 900 + collector_records:
            raise RuntimeError(f"Unexpected temporary test queue count: {count}")
        collector_batches = [(n, size) for n, size, _ in batches[1:]]
        if sum(n for n, _ in collector_batches) != collector_records:
            raise RuntimeError("Collector did not deliver all synthetic events")
        if "INJECTED_RETRY" not in logs(server):
            raise RuntimeError("Collector retry test was not triggered")
        print(
            f"Fluent Bit delivered {collector_records} synthetic records in batches (records, bytes): {collector_batches}",
            flush=True,
        )
        print(
            "Fluent Bit retried after a synthetic connection reset."
            if "--network-failure" in sys.argv
            else "Fluent Bit retried after a synthetic HTTP 503.",
            flush=True,
        )
        print(
            f"Real RabbitMQ confirmed {900 + collector_records} synthetic records in the disposable queue.", flush=True
        )
        docker(
            "run",
            "--rm",
            "--pull",
            "never",
            "--name",
            inspector,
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
            "--cpus",
            "0.25",
            *mount(LAB / "verify_batch_contents.cjs", "/app/verify_batch_contents.cjs"),
            *mount(LAB / "secrets" / "hia-verify.password", "/run/test/rabbit-password"),
            *mount(source, "/run/test/events.json"),
            "--entrypoint",
            "node",
            IMAGE,
            "/app/verify_batch_contents.cjs",
            identifier,
        )
        stats = docker(
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}} {{.CPUPerc}} {{.MemUsage}}",
            server,
            collector,
            "hia-cowrie-lab-rabbitmq-1",
            capture=True,
        )
        print(stats.stdout.decode().strip(), flush=True)
        docker("stop", "-t", "10", collector, capture=True)
        created_collector = False
        docker("exec", server, "node", "/app/verify_batch_server.mjs", "cleanup")
        success = True
finally:
    docker("stop", "-t", "5", inspector, capture=True, check=False)
    if created_collector:
        docker("stop", "-t", "10", collector, capture=True, check=False)
    if created_server:
        docker("stop", "-t", "10", server, capture=True, check=False)
    if created_network:
        docker("network", "rm", network, capture=True, check=False)
    if not success:
        print("Synthetic test topology retained for investigation:", queue, flush=True)
