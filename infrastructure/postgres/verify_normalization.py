"""Verify controlled dual-honeypot events through raw and normalized storage, without printing payloads."""

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infrastructure" / "ingestion"))
import verify_pipeline as cowrie

spec = importlib.util.spec_from_file_location("canary", ROOT / "infrastructure" / "opencanary" / "verify_runtime.py")
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)
# This module only defines the database query helper; importing the older verifier would run it.
import subprocess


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


def main():
    c = cowrie.container_details()
    o = canary.inspect_container()
    cn, on = "hia-cowrie-lab_cowrie_lab", "hia-cowrie-lab_opencanary_lab"
    before_c, before_o = cowrie.source_rows(c["Id"]), canary.read_events(o["Id"])
    started = datetime.now(timezone.utc)
    cowrie.harmless_connection(c["Config"]["Image"], cn, c["NetworkSettings"]["Networks"][cn]["IPAddress"])
    after_c, _ = cowrie.wait_for_connection(c["Id"], before_c)
    client = canary.run_client(
        o["Config"]["Image"], on, o["NetworkSettings"]["Networks"][on]["IPAddress"], uuid.uuid4().hex[:12]
    )
    after_o = canary.read_events(o["Id"])
    finished = datetime.now(timezone.utc)
    if after_o[: len(before_o)] != before_o:
        raise RuntimeError("OpenCanary source log rotated or changed")
    cr = after_c[len(before_c) :]
    op = [row.rstrip(b"\n") for row in after_o[len(before_o) :]]
    if [json.loads(r).get("eventid") for r in cr] != ["cowrie.session.connect", "cowrie.session.closed"]:
        raise RuntimeError("Unexpected Cowrie event sequence")
    if [json.loads(r).get("logtype") for r in op] != [3003, 3000, 3001, 2000]:
        raise RuntimeError("Unexpected OpenCanary event sequence")
    for row in cr:
        timestamp = datetime.fromisoformat(json.loads(row)["timestamp"].replace("Z", "+00:00"))
        if not started - timedelta(seconds=5) <= timestamp <= finished + timedelta(seconds=5):
            raise RuntimeError("Cowrie source time outside controlled window")
    for row in op:
        canary.check_timestamps(
            json.loads(row), datetime.fromisoformat(client["started"]), datetime.fromisoformat(client["finished"])
        )
    for kind, rows in [("cowrie", cr), ("opencanary", op)]:
        for row in rows:
            body = json.loads(row)
            source = "cowrie-lab" if kind == "cowrie" else "opencanary-lab"
            encoded = base64.b64encode(row).decode("ascii")
            lower = (started - timedelta(seconds=5)).isoformat()
            upper = (finished + timedelta(seconds=120)).isoformat()
            if kind == "cowrie":
                checks = """n.original_event_type = j.body->>'eventid' AND n.category = 'connection'
                  AND n.occurred_at = date_trunc('milliseconds', (j.body->>'timestamp')::timestamptz)
                  AND n.original_timestamp = j.body->>'timestamp'
                  AND host(n.source_ip) IS NOT DISTINCT FROM j.body->>'src_ip'
                  AND n.source_port IS NOT DISTINCT FROM (j.body->>'src_port')::int
                  AND host(n.destination_ip) IS NOT DISTINCT FROM j.body->>'dst_ip'
                  AND n.destination_port IS NOT DISTINCT FROM (j.body->>'dst_port')::int
                  AND n.protocol IS NOT DISTINCT FROM j.body->>'protocol' AND n.session_id IS NOT DISTINCT FROM j.body->>'session'
                  AND n.message IS NOT DISTINCT FROM j.body->>'message'"""
            else:
                category = "authentication" if body["logtype"] in (3001, 2000) else "service interaction"
                protocol = "ftp" if body["logtype"] == 2000 else "http"
                checks = f"""n.original_event_type = j.body->>'logtype' AND n.category = '{category}' AND n.protocol = '{protocol}'
                  AND n.occurred_at = date_trunc('milliseconds', ((j.body->>'utc_time') || ' UTC')::timestamptz)
                  AND n.original_timestamp = j.body->>'utc_time'
                  AND host(n.source_ip) = j.body->>'src_host' AND n.source_port = (j.body->>'src_port')::int
                  AND host(n.destination_ip) = j.body->>'dst_host' AND n.destination_port = (j.body->>'dst_port')::int
                  AND n.session_id IS NULL AND n.message IS NULL"""
            sql = f"""SELECT count(*) FROM hia.raw_events r JOIN hia.normalized_events n ON n.raw_event_id = r.publication_id
              CROSS JOIN LATERAL (SELECT (r.raw_event #>> '{{}}')::jsonb AS body) j
              WHERE r.source_id = '{source}' AND r.honeypot_type = '{kind}'
              AND convert_to(r.raw_event #>> '{{}}','UTF8') = decode('{encoded}','base64')
              AND r.received_at BETWEEN '{lower}'::timestamptz AND '{upper}'::timestamptz
              AND n.attributes = j.body AND {checks};"""
            deadline = time.monotonic() + 90
            while int(query(sql)) < 1:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Raw and normalized controlled event did not match")
                time.sleep(1)
    print("Controlled exact raw and normalized matches: Cowrie 2/2, OpenCanary 4/4; these are laboratory test events.")
    print("Controlled UTC interaction window:", started.isoformat(), "to", finished.isoformat())


if __name__ == "__main__":
    main()
