"""Verify OpenCanary raw collection and clean checkpoint recovery."""

from contextlib import closing
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

LAB = Path(__file__).resolve().parent
import importlib.util

spec = importlib.util.spec_from_file_location("opencanary_runtime", LAB.parent / "opencanary" / "verify_runtime.py")
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)
sys.path.insert(0, str(LAB))
import verify_collection as existing

COMPOSE = [*canary.COMPOSE, "--profile", "opencanary-verification"]
SERVICE = "fluent-bit-opencanary"


def rows(container):
    data = canary.run_in_canary(
        container,
        "from pathlib import Path; import sys; sys.stdout.buffer.write(Path('/var/tmp/opencanary.json').read_bytes())",
    )
    canary.require(data.endswith(b"\n"), "Incomplete source record")
    return data.splitlines()


def wait(collector, expected):
    existing.wait_for_collection(collector, expected)


def trigger(container, config, image, baseline):
    network = config["networks"]["opencanary_lab"]["name"]
    address = container["NetworkSettings"]["Networks"][network]["IPAddress"]
    marker = uuid.uuid4().hex[:12]
    client = canary.run_client(image, network, address, marker)
    canary.require(
        [client[k]["status"] for k in ("redirect", "page", "login", "ftp")] == [302, 200, 200, "530"],
        "Unexpected protocol response",
    )
    result = rows(container["Id"])
    canary.require(result[: len(baseline)] == baseline, "Source rotated or changed")
    canary.require(
        [json.loads(x)["logtype"] for x in result[len(baseline) :]] == [3003, 3000, 3001, 2000],
        "Unexpected new event types",
    )
    return result


def main():
    config = json.loads(canary.docker(*COMPOSE, "config", "--format", "json"))
    image = config["services"]["opencanary"]["image"]
    container = canary.inspect_container()
    collector_id = canary.docker(*COMPOSE, "ps", "-q", SERVICE).decode().strip()
    collector = json.loads(canary.docker("inspect", collector_id))[0]
    host = collector["HostConfig"]
    canary.require(
        host["NetworkMode"] == "none"
        and not host["Privileged"]
        and not host["PortBindings"]
        and host["ReadonlyRootfs"]
        and host["CapDrop"] == ["ALL"]
        and "no-new-privileges:true" in host["SecurityOpt"]
        and collector["Config"]["User"] == "65532:65532"
        and host["GroupAdd"] == ["65534"]
        and host["Memory"] == host["MemorySwap"] == 128 * 1024**2
        and host["NanoCpus"] == 250000000,
        "Collector isolation differs",
    )
    mounts = {(m["Type"], m.get("Name"), m["Destination"], m["RW"]) for m in collector["Mounts"]}
    canary.require(
        mounts
        == {
            ("volume", config["volumes"]["opencanary_logs"]["name"], "/opencanary-logs", False),
            ("volume", config["volumes"]["fluent_bit_opencanary_verify_state"]["name"], "/home/nonroot", True),
            ("bind", None, "/fluent-bit/etc/opencanary-verification.conf", False),
        },
        "Unexpected mounts",
    )
    before = rows(container["Id"])
    wait(collector_id, before)
    print(f"Existing: {len(before)} exact records", flush=True)
    live = trigger(container, config, image, before)
    wait(collector_id, live)
    print(f"Online: {len(live) - len(before)} exact records", flush=True)
    canary.docker(*COMPOSE, "stop", "-t", "15", SERVICE)
    try:
        state = json.loads(canary.docker("inspect", collector_id))[0]["State"]
        canary.require(state["ExitCode"] == 0, "Collector shutdown failed")
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "tail.db"
            canary.docker("cp", f"{collector_id}:/home/nonroot/tail.db", str(db))
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as connection:
                offsets = connection.execute(
                    "select offset from in_tail_files where name=?", ("/opencanary-logs/opencanary.json",)
                ).fetchall()
            canary.require(offsets == [(sum(len(r) + 1 for r in live),)], "Checkpoint offset differs")
            print(f"Clean checkpoint: {offsets[0][0]} bytes", flush=True)
        offline = trigger(container, config, image, live)
    finally:
        canary.docker(*COMPOSE, "start", SERVICE)
    wait(collector_id, offline)
    time.sleep(3)
    canary.require(existing.collected_rows(collector_id) == offline, "Missing or duplicate records after restart")
    canary.require(rows(container["Id"]) == offline, "Unexpected source activity")
    print(
        f"Restart: {len(offline) - len(live)} offline events; {len(offline)}/{len(offline)} exact records, no duplicates",
        flush=True,
    )
    print(
        canary.docker(
            "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", collector_id, container["Id"]
        )
        .decode()
        .strip()
    )


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError, sqlite3.Error) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        sys.exit(1)
