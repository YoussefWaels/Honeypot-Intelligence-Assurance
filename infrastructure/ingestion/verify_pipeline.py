"""Verify the running Stage 2.5 pipeline without exporting event payloads or credentials."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB.parent / "fluent-bit"))
from verify_collection import source_rows, harmless_connection, wait_for_connection
from verify_runtime import COMPOSE, docker, require, container_details, check_isolation, volume_names

INGESTION = [*COMPOSE, "--profile", "ingestion"]
CA = (LAB / "secrets" / "tls-v2" / "ca.pem").read_text()


def service(name):
    identifier = docker(*INGESTION, "ps", "-q", name).decode().strip()
    require(identifier, f"{name} must be running")
    return json.loads(docker("inspect", identifier))[0]


def node_probe(backend_id, source):
    return docker("exec", "-i", backend_id, "node", "-", input_data=source.encode())


def report(backend_id):
    source = f"""const https = require('node:https');
https.get({{host:'127.0.0.1', port:8443, servername:'backend-ingestion', ca:{json.dumps(CA)},
path:'/api/v1/laboratory/report', rejectUnauthorized:true}}, res => {{
  if (res.statusCode !== 200) process.exit(1);
  res.pipe(process.stdout);
}}).on('error', () => process.exit(1));
"""
    return json.loads(node_probe(backend_id, source))


def fingerprints(rows):
    return Counter(hashlib.sha256(row).hexdigest() for row in rows)


def wait_for_events(backend_id, rows):
    expected = fingerprints(rows)
    deadline = time.monotonic() + 45
    while True:
        received = report(backend_id)
        events = received["events"]
        require(received["count"] == len(events), "Inconsistent laboratory report")
        require(
            all(e["sourceId"] == "cowrie-lab" and e["sourceType"] == "cowrie" and e["receivedAt"] for e in events),
            "Incorrect trusted source attribution or missing receipt time",
        )
        actual = Counter(e["sha256"] for e in events)
        require(not (actual.keys() - expected.keys()), "Unexpected event fingerprint")
        if not expected - actual:
            return received["count"], sum((actual - expected).values())
        require(time.monotonic() < deadline, "Timed out awaiting source event fingerprints")
        time.sleep(0.5)


def verify_network(backend, collector, cowrie):
    network_name = "hia-cowrie-lab_ingestion_lab"
    network = json.loads(docker("network", "inspect", network_name))[0]
    require(
        network["Internal"]
        and not network["EnableIPv6"]
        and network["Options"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated",
        "Ingestion network is not isolated",
    )
    require(set(network["Containers"]) == {backend["Id"], collector["Id"]}, "Unexpected ingestion network members")
    for instance in (backend, collector):
        host = instance["HostConfig"]
        require(set(instance["NetworkSettings"]["Networks"]) == {network_name}, "Unexpected service network")
        require(
            not host["PortBindings"]
            and not host["Privileged"]
            and host["ReadonlyRootfs"]
            and host["CapDrop"] == ["ALL"],
            "Service isolation differs",
        )
        require(not host["CapAdd"] and "no-new-privileges:true" in host["SecurityOpt"], "Unexpected privilege settings")
        require(not any("docker.sock" in mount["Destination"] for mount in instance["Mounts"]), "Docker socket mounted")
    require(
        backend["Config"]["User"] == "1000:1000" and collector["Config"]["User"] == "65532:65532",
        "Unexpected runtime user",
    )
    require(
        volume_names(collector)
        == {
            "/home/nonroot": "hia-cowrie-lab_fluent_bit_ingest_state",
            "/cowrie-logs": volume_names(cowrie)["/cowrie/cowrie-git/var/log/cowrie"],
        },
        "Unexpected collector volumes",
    )
    require(
        all(not mount["RW"] for mount in collector["Mounts"] if mount["Destination"] != "/home/nonroot"),
        "Collector has writable source or credentials",
    )
    require(all(not mount["RW"] for mount in backend["Mounts"]), "Backend has writable mounts")
    return backend["NetworkSettings"]["Networks"][network_name]["IPAddress"]


def verify_tls(backend_id, address):
    source = f"""const https = require('node:https');
const assert = require('node:assert/strict');
const ca = {json.dumps(CA)};
function probe(options, path='/health', auth) {{
  return new Promise((resolve,reject) => {{
    const req = https.request({{host:'127.0.0.1',port:8443,servername:'backend-ingestion',ca,rejectUnauthorized:true,
        ...options, path, method:auth?'POST':'GET', headers:auth?{{Authorization:'Basic '+Buffer.from(auth).toString('base64'),'Content-Type':'application/json'}}:{{}}}},
        res => {{res.resume();res.on('end',()=>resolve(res.statusCode));}});
    req.on('error',reject); req.setTimeout(5000,()=>req.destroy()); req.end(auth?'[]':undefined);
  }});
}}
(async () => {{
  assert.equal(await probe({{}}),200);
  await assert.rejects(probe({{ca:undefined}}), e=>['UNABLE_TO_VERIFY_LEAF_SIGNATURE','UNABLE_TO_GET_ISSUER_CERT_LOCALLY','SELF_SIGNED_CERT_IN_CHAIN'].includes(e.code));
  await assert.rejects(probe({{servername:'wrong.invalid'}}),e=>e.code==='ERR_TLS_CERT_ALTNAME_INVALID');
  assert.equal(await probe({{}},'/api/v1/ingestion/events','cowrie-lab:synthetic-wrong-token'),401);
  assert.equal(await probe({{host:{json.dumps(address)}}},'/api/v1/laboratory/report'),404);
  console.log('Trusted TLS accepted; untrusted CA and hostname mismatch rejected; incorrect credentials returned 401; non-loopback report returned 404.');
}})().catch(()=>process.exit(1));
"""
    print(node_probe(backend_id, source).decode().strip(), flush=True)


def retry_count(collector_id):
    logs = subprocess.run(["docker", "logs", collector_id], capture_output=True, check=True)
    return sum(
        b"failed to flush chunk" in line and b"retry" in line for line in (logs.stdout + logs.stderr).splitlines()
    )


def verify_collector_tls(backend, collector, address):
    """Use disposable replacement collectors, retaining real ingestion offsets and data."""
    before = report(backend["Id"])["count"]
    image = collector["Config"]["Image"]
    docker(*INGESTION, "stop", "-t", "15", "fluent-bit-ingestion")
    try:
        for label, host, trusted in [
            ("untrusted CA", "backend-ingestion", False),
            ("hostname mismatch", address, True),
        ]:
            name = "hia-ingestion-tls-" + uuid.uuid4().hex[:10]
            arguments = [
                "run",
                "-d",
                "--rm",
                "--pull",
                "never",
                "--name",
                name,
                "--network",
                "hia-cowrie-lab_ingestion_lab",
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
                "--memory-swap",
                "128m",
                "--cpus",
                "0.25",
            ]
            options = [
                "-i",
                "dummy",
                "-p",
                'dummy={"raw_event":"{}"}',
                "-p",
                "samples=1",
                "-o",
                "http",
                "-p",
                f"host={host}",
                "-p",
                "port=8443",
                "-p",
                "uri=/api/v1/ingestion/events",
                "-p",
                "format=json",
                "-p",
                "tls=on",
                "-p",
                "tls.verify=on",
                "-p",
                "tls.verify_hostname=on",
                "-p",
                "retry_limit=1",
                "-f",
                "1",
            ]
            if trusted:
                arguments += [
                    "--mount",
                    f"type=bind,source={LAB / 'secrets' / 'tls-v2' / 'ca.pem'},target=/run/ca.pem,readonly",
                ]
                options += ["-p", "tls.ca_file=/run/ca.pem"]
            try:
                identifier = docker(*arguments, image, *options).decode().strip()
                deadline = time.monotonic() + 15
                while True:
                    logs = subprocess.run(["docker", "logs", identifier], capture_output=True, check=True)
                    diagnostic = (logs.stdout + logs.stderr).lower()
                    if (
                        b"certificate verify failed" in diagnostic
                        or b"certificate verification failed" in diagnostic
                        or b"hostname mismatch" in diagnostic
                        or b"certificate validation failed" in diagnostic
                    ):
                        break
                    require(
                        time.monotonic() < deadline, f"Fluent Bit did not report TLS verification failure for {label}"
                    )
                    time.sleep(0.5)
                print(f"Fluent Bit negative TLS probe: {label} rejected", flush=True)
            finally:
                if (
                    name
                    in docker("ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}").decode().splitlines()
                ):
                    docker("rm", "-f", "-v", name)
    finally:
        docker(*INGESTION, "start", "fluent-bit-ingestion")
    require(report(backend["Id"])["count"] == before, "Negative Fluent Bit probes changed accepted event count")


def main():
    cowrie = container_details()
    config = json.loads(docker(*INGESTION, "config", "--format", "json"))
    image = config["services"]["cowrie"]["image"]
    image_id = json.loads(docker("image", "inspect", image))[0]["Id"]
    network = config["networks"]["cowrie_lab"]["name"]
    cowrie_address = check_isolation(cowrie, network, image_id)
    backend, collector = service("backend-ingestion"), service("fluent-bit-ingestion")
    address = verify_network(backend, collector, cowrie)
    before = source_rows(cowrie["Id"])
    require(
        0 < len(before) <= 252 and sum(map(len, before)) < 7 * 1024**2, "Existing workload exceeds test sink budget"
    )
    count, duplicates = wait_for_events(backend["Id"], before)
    print(f"Existing events: {len(before)} fingerprints matched, {count} accepted, {duplicates} duplicates", flush=True)
    verify_tls(backend["Id"], address)
    verify_collector_tls(backend, collector, address)
    require(report(backend["Id"])["count"] == count, "Negative tests unexpectedly accepted an event")
    harmless_connection(image, network, cowrie_address)
    live, session = wait_for_connection(cowrie["Id"], before)
    count, duplicates = wait_for_events(backend["Id"], live)
    print(f"Live session {session}: {len(live) - len(before)} new events; {count} accepted", flush=True)
    retries = retry_count(collector["Id"])
    docker("pause", backend["Id"])
    try:
        harmless_connection(image, network, cowrie_address)
        offline, session = wait_for_connection(cowrie["Id"], live)
        deadline = time.monotonic() + 25
        while retry_count(collector["Id"]) <= retries:
            require(time.monotonic() < deadline, "Collector did not report a retry during API unavailability")
            time.sleep(0.5)
        print("Collector reported a retry while API was paused.", flush=True)
    finally:
        docker("unpause", backend["Id"])
    count, duplicates = wait_for_events(backend["Id"], offline)
    print(
        f"Retry session {session}: {len(offline) - len(live)} new events; {len(offline)} source fingerprints, {count} accepted, {duplicates} duplicate receipts",
        flush=True,
    )
    current = container_details()
    require(current["Id"] == cowrie["Id"], "Cowrie was recreated during integration")
    check_isolation(current, network, image_id)
    verify_network(service("backend-ingestion"), service("fluent-bit-ingestion"), current)
    print(
        docker(
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}} {{.MemUsage}} {{.CPUPerc}}",
            backend["Id"],
            collector["Id"],
            cowrie["Id"],
        )
        .decode()
        .strip()
    )
    print("Stage 2.5 end-to-end verification passed.")


if __name__ == "__main__":
    raise SystemExit(
        "The Phase 2 laboratory-sink verifier is retired. Use infrastructure/rabbitmq/verify_sink.py for the durable sink."
    )
