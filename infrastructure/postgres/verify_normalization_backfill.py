"""Run bounded backfill and compare a historical raw-record snapshot without printing evidence."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infrastructure" / "compose.yaml")]


def query(sql):
    return (
        subprocess.run(
            [
                *COMPOSE,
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


def snapshot(cutoff):
    return query(
        f"SELECT count(*)::text || ':' || coalesce(md5(string_agg(row_to_json(r)::text, '' ORDER BY r.publication_id)), '') FROM hia.raw_events r WHERE inserted_at <= '{cutoff}'::timestamptz"
    )


def pending(cutoff):
    return int(
        query(
            f"SELECT count(*) FROM hia.raw_events r WHERE r.inserted_at <= '{cutoff}'::timestamptz AND NOT EXISTS (SELECT 1 FROM hia.normalized_events n WHERE n.raw_event_id=r.publication_id) AND NOT EXISTS (SELECT 1 FROM hia.normalization_failures f WHERE f.raw_event_id=r.publication_id)"
        )
    )


def batch():
    result = subprocess.run(
        [
            *COMPOSE,
            "--profile",
            "worker",
            "run",
            "--rm",
            "--no-deps",
            "-e",
            "NORMALIZATION_BATCH_SIZE=50",
            "--entrypoint",
            "node",
            "raw-event-worker",
            "dist/modules/normalization/backfill.js",
        ],
        capture_output=True,
        check=True,
        timeout=120,
    )
    return result.stdout.decode().strip()


def main():
    cutoff = query("SELECT now()")
    before = snapshot(cutoff)
    initial = pending(cutoff)
    batches = 0
    while True:
        output = batch()
        batches += 1
        if output == "Normalization batch scanned 0 records.":
            break
        if batches >= 100:
            raise RuntimeError("Backfill did not finish within 100 batches")
    if pending(cutoff) != 0:
        raise RuntimeError("Historical pending records remain")
    if snapshot(cutoff) != before:
        raise RuntimeError("Historical raw records changed")
    if batch() != "Normalization batch scanned 0 records.":
        raise RuntimeError("Repeated backfill was not empty")
    if snapshot(cutoff) != before:
        raise RuntimeError("Historical raw records changed after repeated backfill")
    print(
        f"Historical snapshot: {initial} pending records processed; {batches} bounded runs through empty; repeated run empty; all pre-cutoff raw records unchanged."
    )
    print("Historical records include controlled synthetic data and are not operational statistics.")


if __name__ == "__main__":
    main()
