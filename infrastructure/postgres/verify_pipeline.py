"""Match fresh, controlled honeypot source lines with persisted events without printing payloads."""

import base64
from datetime import datetime, timezone, timedelta
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infrastructure" / "ingestion"))
import verify_pipeline as cowrie

spec = importlib.util.spec_from_file_location("canary", ROOT / "infrastructure" / "opencanary" / "verify_runtime.py")
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)


def query(sql):
    return (
        subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(ROOT / "infrastructure" / "compose.yaml"),
                "exec",
                "-T",
                "postgres",
                "psql",
                "-U",
                "hia_admin",
                "-d",
                "hia",
                "-X",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
            ],
            input=sql.encode(),
            capture_output=True,
            check=True,
            timeout=30,
        )
        .stdout.decode()
        .strip()
    )


c = cowrie.container_details()
o = canary.inspect_container()
cn = "hia-cowrie-lab_cowrie_lab"
on = "hia-cowrie-lab_opencanary_lab"
before_c = cowrie.source_rows(c["Id"])
before_o = canary.read_events(o["Id"])
started = datetime.now(timezone.utc)
cowrie.harmless_connection(c["Config"]["Image"], cn, c["NetworkSettings"]["Networks"][cn]["IPAddress"])
after_c, _ = cowrie.wait_for_connection(c["Id"], before_c)
client = canary.run_client(
    o["Config"]["Image"], on, o["NetworkSettings"]["Networks"][on]["IPAddress"], uuid.uuid4().hex[:12]
)
after_o = canary.read_events(o["Id"])
finished = datetime.now(timezone.utc)
if after_o[: len(before_o)] != before_o:
    raise RuntimeError("Source log rotated or changed")
rows = [("cowrie-lab", "cowrie", row) for row in after_c[len(before_c) :]] + [
    ("opencanary-lab", "opencanary", row.rstrip(b"\n")) for row in after_o[len(before_o) :]
]
if len(rows) != 6 or sum(source == "cowrie-lab" for source, _, _ in rows) != 2:
    raise RuntimeError("Unexpected fresh source record count")
for row in after_c[len(before_c) :]:
    timestamp = datetime.fromisoformat(json.loads(row)["timestamp"].replace("Z", "+00:00"))
    if not started - timedelta(seconds=5) <= timestamp <= finished + timedelta(seconds=5):
        raise RuntimeError("Cowrie source timestamp outside interaction window")
for row in after_o[len(before_o) :]:
    canary.check_timestamps(
        json.loads(row), datetime.fromisoformat(client["started"]), datetime.fromisoformat(client["finished"])
    )
for source, kind, raw in rows:
    encoded = base64.b64encode(raw).decode("ascii")
    lower = (started - timedelta(seconds=5)).isoformat()
    # Compare bytes in PostgreSQL; never return payloads or hashes to the terminal.
    sql = f"SELECT count(*) FROM hia.raw_events WHERE source_id = '{source}' AND honeypot_type = '{kind}' AND convert_to(raw_event #>> '{{}}','UTF8') = decode('{encoded}','base64') AND received_at >= '{lower}'::timestamptz AND inserted_at >= received_at;"
    deadline = time.monotonic() + 90
    while int(query(sql)) < 1:
        if time.monotonic() >= deadline:
            raise RuntimeError("Fresh source record was not persisted with matching attribution and timestamps")
        time.sleep(1)
print("Matched fresh source bytes, authenticated attribution, receipt and insertion times: Cowrie 2/2; OpenCanary 4/4.")
print("Controlled Stage 5.4 interactions are laboratory test events, not operational statistics.")
