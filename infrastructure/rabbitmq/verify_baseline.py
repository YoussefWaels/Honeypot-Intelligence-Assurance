"""Verify fresh dual-honeypot receipts in the existing temporary sink without printing events."""

from collections import Counter
import hashlib
import importlib.util
from pathlib import Path
import sys
import time
import uuid

raise SystemExit("Historical pre-Phase-4 baseline only; the runtime laboratory sink has been removed.")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ingestion"))
import verify_pipeline as pipeline

spec = importlib.util.spec_from_file_location("canary_verifier", ROOT / "opencanary" / "verify_runtime.py")
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)

backend = pipeline.service("backend-ingestion")
cowrie = pipeline.container_details()
canary_container = canary.inspect_container()
original = pipeline.report(backend["Id"])["events"]
before = Counter((x["sourceId"], x["sha256"]) for x in original)
cowrie_before = pipeline.source_rows(cowrie["Id"])
canary_before = canary.read_events(canary_container["Id"])
cowrie_network = "hia-cowrie-lab_cowrie_lab"
canary_network = "hia-cowrie-lab_opencanary_lab"
pipeline.harmless_connection(
    cowrie["Config"]["Image"], cowrie_network, cowrie["NetworkSettings"]["Networks"][cowrie_network]["IPAddress"]
)
cowrie_after, _ = pipeline.wait_for_connection(cowrie["Id"], cowrie_before)
canary.run_client(
    canary_container["Config"]["Image"],
    canary_network,
    canary_container["NetworkSettings"]["Networks"][canary_network]["IPAddress"],
    uuid.uuid4().hex[:12],
)
canary_after = canary.read_events(canary_container["Id"])
if canary_after[: len(canary_before)] != canary_before:
    raise RuntimeError("OpenCanary log rotation occurred during verification")
new_rows = {
    "cowrie-lab": cowrie_after[len(cowrie_before) :],
    "opencanary-lab": [row.rstrip(b"\n") for row in canary_after[len(canary_before) :]],
}
if len(new_rows["cowrie-lab"]) != 2 or len(new_rows["opencanary-lab"]) != 4:
    raise RuntimeError("Unexpected number of synthetic test events")
expected = Counter((source, hashlib.sha256(row).hexdigest()) for source, rows in new_rows.items() for row in rows)
deadline = time.monotonic() + 60
while True:
    events = pipeline.report(backend["Id"])["events"]
    observed = Counter((e["sourceId"], e["sha256"]) for e in events)
    if not expected - (observed - before):
        for event in events:
            if (event["sourceId"], event["sha256"]) in expected:
                assert event["sourceType"] == ("cowrie" if event["sourceId"] == "cowrie-lab" else "opencanary")
        print(
            "Fresh Cowrie (2) and OpenCanary (4) event fingerprints reached the temporary sink with correct attribution."
        )
        break
    if time.monotonic() >= deadline:
        raise RuntimeError("Timed out waiting for fresh source event fingerprints")
    time.sleep(0.5)
