"""Verify raw lines, rotation, and a clean restart of the isolated Fluent Bit collector."""

from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid


LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB.parent / "cowrie"))
from verify_runtime import (  # noqa: E402
    COMPOSE,
    LOG_DIRECTORY,
    PYTHON,
    check_isolation,
    container_details,
    docker,
    require,
    run_in_cowrie,
    volume_names,
    wait_for_ssh,
)

VERIFICATION = [*COMPOSE, "--profile", "verification"]
COLLECTOR_CONFIG = "/fluent-bit/etc/verification.conf"
COLLECTOR_PATH = "/cowrie-logs/cowrie.json"


def source_rows(cowrie_id):
    source = f"""from pathlib import Path
import sys
sys.stdout.buffer.write(Path({(LOG_DIRECTORY + "/cowrie.json")!r}).read_bytes())
"""
    data = run_in_cowrie(cowrie_id, source)
    # Only completed LF-delimited records have been emitted by Cowrie.
    rows = data.split(b"\n")[:-1]
    for row in rows:
        require(isinstance(json.loads(row), dict), "Expected an NDJSON object in the Cowrie source")
    return rows


def collected_rows(collector_id):
    rows = []
    for line in docker("logs", collector_id).split(b"\n"):
        if line.startswith(b"{"):
            record = json.loads(line)
            require(
                set(record) == {"raw_event"} and isinstance(record["raw_event"], str),
                "Unexpected Fluent Bit output record",
            )
            rows.append(record["raw_event"].encode("utf-8"))
    return rows


def wait_for_collection(collector_id, expected, unordered=False):
    deadline = time.monotonic() + 20
    while True:
        actual = collected_rows(collector_id)
        if len(actual) >= len(expected):
            matches = Counter(actual) == Counter(expected) if unordered else actual == expected
            require(
                matches,
                f"Raw-event mismatch: {sum((Counter(expected) - Counter(actual)).values())} missing, "
                f"{sum((Counter(actual) - Counter(expected)).values())} extra, or incorrect order",
            )
            return actual
        require(
            time.monotonic() < deadline,
            f"Collection timed out: received {len(actual)} of {len(expected)} expected records",
        )
        time.sleep(0.5)


def remove_temporary_container(name):
    remaining = docker("ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}").decode().splitlines()
    if name in remaining:
        # The UUID-based name identifies only the temporary test container.
        docker("rm", "-f", "-v", name)
    require(
        name not in docker("ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}").decode().splitlines(),
        "A temporary verification container remains",
    )


def write_fixture(cowrie_image, volume, source, data=None):
    """Write only to the disposable fixture volume using the existing non-root Python image."""
    name = "hia-fluent-bit-writer-" + uuid.uuid4().hex[:12]
    try:
        docker(
            "run",
            "--rm",
            "-i",
            "--pull",
            "never",
            "--name",
            name,
            "--network",
            "none",
            "--user",
            "999:999",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "64m",
            "--memory-swap",
            "64m",
            "--cpus",
            "0.1",
            "--pids-limit",
            "32",
            "--tmpfs",
            "/cowrie/cowrie-git/var:ro,size=1m,noexec,nosuid,nodev",
            "--mount",
            f"type=volume,source={volume},target=/cowrie/cowrie-git/etc",
            "--entrypoint",
            PYTHON,
            cowrie_image,
            "-c",
            source,
            input_data=data,
        )
    finally:
        remove_temporary_container(name)


def verify_fixture(image, cowrie_image):
    """Exercise whitespace, Unicode, long-line skipping and rotation apart from Cowrie's logs."""
    name = "hia-fluent-bit-fixture-" + uuid.uuid4().hex[:12]
    first = b' \t{ "z" : 1, "timestamp" : "2001-01-01T00:00:00Z", "a" : "\\u00e9" }  '
    second = '{"text":"caf\u00e9","timestamp":"2001-01-02T00:00:00Z","n":2}'.encode("utf-8")
    oversized = b'{"oversized":"' + b"x" * 300_000 + b'"}'
    following = b'{ "after_oversized" : true }'
    new_file = b'{"rotation":"new file", "timestamp" : "2001-01-03T00:00:00Z"}'
    late = b'{ "rotation" : "late write to old file" }'
    # Use a Docker-managed volume to exercise the same Linux filesystem and
    # inotify semantics as the real Cowrie log volume, even on Docker Desktop.
    volume = docker("volume", "create", name).decode().strip()
    require(volume == name, "Unexpected disposable fixture volume name")
    try:
        initial_write = """from pathlib import Path
import sys
Path('/cowrie/cowrie-git/etc/cowrie.json').write_bytes(sys.stdin.buffer.read())
"""
        write_fixture(cowrie_image, volume, initial_write, b"\n".join([first, second, oversized, following]) + b"\n")
        collector_id = (
            docker(
                "run",
                "-d",
                "--rm",
                "--pull",
                "never",
                "--name",
                name,
                "--network",
                "none",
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
                "--pids-limit",
                "64",
                "--volume",
                "/home/nonroot",
                "--log-driver",
                "local",
                "--log-opt",
                "max-size=1m",
                "--log-opt",
                "max-file=2",
                "--mount",
                f"type=volume,source={volume},target=/cowrie-logs,readonly",
                "--mount",
                f"type=bind,source={LAB / 'verification.conf'},target={COLLECTOR_CONFIG},readonly",
                image,
                "-c",
                COLLECTOR_CONFIG,
            )
            .decode()
            .strip()
        )
        expected = [first, second, following]
        wait_for_collection(collector_id, expected)
        print(
            "Fixture: exact whitespace, field order, Unicode and timestamp preservation; oversized line skipped",
            flush=True,
        )

        new_file_line = new_file + b"\n"
        late_line = late + b"\n"
        rotation = f"""from pathlib import Path
active = Path('/cowrie/cowrie-git/etc/cowrie.json')
rotated = active.with_name('cowrie.json.rotated')
active.rename(rotated)
active.write_bytes({new_file_line!r})
with rotated.open('ab') as file:
    file.write({late_line!r})
"""
        write_fixture(cowrie_image, volume, rotation)
        wait_for_collection(collector_id, [*expected, new_file, late], unordered=True)
        print("Fixture rotation: new-file and late old-file records collected once", flush=True)
        docker("stop", "-t", "10", collector_id)
    finally:
        remove_temporary_container(name)
        docker("volume", "rm", volume)


def harmless_connection(image, network, address):
    name = "hia-fluent-bit-connection-" + uuid.uuid4().hex[:12]
    client = """import socket, sys
with socket.create_connection((sys.argv[1], 2222), timeout=5) as connection:
    assert connection.recv(256).startswith(b'SSH-'), 'Missing SSH identification'
"""
    try:
        docker(
            "run",
            "--rm",
            "--pull",
            "never",
            "--name",
            name,
            "--network",
            network,
            "--dns",
            "127.0.0.1",
            "--user",
            "999:999",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "64m",
            "--memory-swap",
            "64m",
            "--cpus",
            "0.1",
            "--pids-limit",
            "32",
            "--tmpfs",
            "/cowrie/cowrie-git/etc:ro,size=1m,noexec,nosuid,nodev",
            "--tmpfs",
            "/cowrie/cowrie-git/var:ro,size=1m,noexec,nosuid,nodev",
            "--entrypoint",
            PYTHON,
            image,
            "-c",
            client,
            address,
        )
    finally:
        remove_temporary_container(name)


def wait_for_connection(cowrie_id, previous):
    deadline = time.monotonic() + 10
    while True:
        current = source_rows(cowrie_id)
        require(current[: len(previous)] == previous, "Source log changed or rotated during the controlled test")
        events = [json.loads(row) for row in current[len(previous) :]]
        ids = [event["eventid"] for event in events]
        if "cowrie.session.closed" in ids:
            require(
                ids == ["cowrie.session.connect", "cowrie.session.closed"],
                "Expected only one harmless connection and closure",
            )
            require(events[0]["session"] == events[1]["session"], "Connection events have different sessions")
            return current, events[0]["session"]
        require(time.monotonic() < deadline, "Cowrie did not record the connection and closure")
        time.sleep(0.25)


def collector_details(configuration):
    collector_id = docker(*VERIFICATION, "ps", "-q", "fluent-bit").decode().strip()
    require(collector_id and "\n" not in collector_id, "Start the single Fluent Bit verification service first")
    collector = json.loads(docker("inspect", collector_id))[0]
    image_id = json.loads(docker("image", "inspect", configuration["services"]["fluent-bit"]["image"]))[0]["Id"]
    host = collector["HostConfig"]
    require(
        collector["State"]["Running"] and collector["Image"] == image_id, "Collector is not running the pinned image"
    )
    require(
        host["NetworkMode"] == "none" and set(collector["NetworkSettings"]["Networks"]) <= {"none"},
        "Collector has network connectivity",
    )
    require(
        not host["PortBindings"] and not host["PublishAllPorts"] and not host["Privileged"],
        "Collector has host port bindings or privileges",
    )
    require(
        collector["Config"]["User"] == "65532:65532" and host["GroupAdd"] == ["999"] and host["ReadonlyRootfs"],
        "Collector's non-root or filesystem configuration differs",
    )
    require(
        host["CapDrop"] == ["ALL"]
        and not host["CapAdd"]
        and not host["Devices"]
        and "no-new-privileges:true" in host["SecurityOpt"],
        "Collector privilege controls differ",
    )
    require(
        host["Memory"] == host["MemorySwap"] == 128 * 1024**2 and host["NanoCpus"] == 250_000_000,
        "Collector resource limits differ",
    )
    expected_mounts = {
        ("volume", configuration["volumes"]["cowrie_logs"]["name"], "/cowrie-logs", False),
        ("volume", configuration["volumes"]["fluent_bit_verify_state"]["name"], "/home/nonroot", True),
        ("bind", None, COLLECTOR_CONFIG, False),
    }
    mounts = {(m["Type"], m.get("Name"), m["Destination"], m["RW"]) for m in collector["Mounts"]}
    require(mounts == expected_mounts, "Collector is mounting unexpected or writable Cowrie data")
    return collector


def checkpoint_offset(collector_id):
    # Read a temporary copy of only the SQLite database after graceful shutdown.
    with tempfile.TemporaryDirectory(prefix="hia-fluent-bit-offset-") as directory:
        database = Path(directory) / "tail.db"
        docker("cp", f"{collector_id}:/home/nonroot/tail.db", str(database))
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT offset FROM in_tail_files WHERE name = ?", (COLLECTOR_PATH,)).fetchall()
        require(len(rows) == 1, "Expected one persisted offset for the active Cowrie log")
        return rows[0][0]


def main():
    configuration = json.loads(docker(*VERIFICATION, "config", "--format", "json"))
    cowrie_image = configuration["services"]["cowrie"]["image"]
    cowrie_image_id = json.loads(docker("image", "inspect", cowrie_image))[0]["Id"]
    network = configuration["networks"]["cowrie_lab"]["name"]
    cowrie = container_details()
    address = check_isolation(cowrie, network, cowrie_image_id)
    collector = collector_details(configuration)
    collector_id = collector["Id"]
    require(
        volume_names(cowrie)[LOG_DIRECTORY] == configuration["volumes"]["cowrie_logs"]["name"],
        "Collector's source is not the running Cowrie log volume",
    )

    verify_fixture(configuration["services"]["fluent-bit"]["image"], cowrie_image)
    original = source_rows(cowrie["Id"])
    require(original, "Expected existing Cowrie events in the active log")
    wait_for_collection(collector_id, original)
    print(f"Existing events: {len(original)}/{len(original)} exact raw_event matches", flush=True)

    harmless_connection(cowrie_image, network, address)
    before_stop, live_session = wait_for_connection(cowrie["Id"], original)
    wait_for_collection(collector_id, before_stop)
    print(f"Live connection {live_session}: {len(before_stop) - len(original)} new exact raw_event matches", flush=True)

    docker(*VERIFICATION, "stop", "-t", "15", "fluent-bit")
    try:
        stopped = json.loads(docker("inspect", collector_id))[0]["State"]
        require(not stopped["Running"] and stopped["ExitCode"] == 0, "Collector did not shut down cleanly")
        offset = checkpoint_offset(collector_id)
        require(offset == sum(len(row) + 1 for row in before_stop), "Persisted Tail offset does not match source bytes")
        require(collected_rows(collector_id) == before_stop, "Unexpected output during graceful stop")
        print(f"Graceful stop: persisted offset {offset} bytes matches complete source records", flush=True)

        harmless_connection(cowrie_image, network, address)
        after_stop, offline_session = wait_for_connection(cowrie["Id"], before_stop)
    finally:
        docker(*VERIFICATION, "start", "fluent-bit")

    after = collector_details(configuration)
    require(after["Id"] == collector_id, "Expected a clean restart of the existing collector container")
    require(volume_names(after) == volume_names(collector), "Collector state volume changed on restart")
    wait_for_collection(collector_id, after_stop)
    time.sleep(3)  # Allow additional flush/refresh cycles with the source idle.
    require(collected_rows(collector_id) == after_stop, "Duplicate or missing records after clean restart")
    require(source_rows(cowrie["Id"]) == after_stop, "Unexpected source activity during restart verification")
    print(
        f"Restart: {len(after_stop) - len(before_stop)} offline records from session {offline_session} collected",
        flush=True,
    )
    print(
        f"Final equality: {len(after_stop)}/{len(after_stop)} exact raw_event matches; zero extra records", flush=True
    )

    cowrie_after = container_details()
    require(
        cowrie_after["Id"] == cowrie["Id"] and volume_names(cowrie_after) == volume_names(cowrie),
        "Cowrie container or volumes changed",
    )
    check_isolation(cowrie_after, network, cowrie_image_id)
    wait_for_ssh(cowrie_after["Id"])
    require(not after["State"]["OOMKilled"] and not cowrie_after["State"]["OOMKilled"], "A service was OOM-killed")
    print("Cowrie SSH listener, container ID, volume mounts and original isolation controls retained")
    print(
        docker("stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", collector_id, cowrie["Id"])
        .decode()
        .strip()
    )
    print("Stage 2.3 verification passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError, sqlite3.Error) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        sys.exit(1)
