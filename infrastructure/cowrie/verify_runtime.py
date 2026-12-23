"""Verify Cowrie authentication events and persistence in the isolated lab."""

from collections import Counter
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid


LAB = Path(__file__).resolve().parent
COMPOSE = ["compose", "-f", str(LAB.parent / "compose.yaml"), "--project-name", "hia-cowrie-lab"]
PYTHON = "/cowrie/cowrie-env/bin/python3"
LOG_DIRECTORY = "/cowrie/cowrie-git/var/log/cowrie"
STATE_DIRECTORY = "/cowrie/cowrie-git/var/lib/cowrie"
REQUIRED_EVENTS = ("cowrie.session.connect", "cowrie.login.failed", "cowrie.login.success", "cowrie.session.closed")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def docker(*arguments, input_data=None, timeout=45):
    result = subprocess.run(["docker", *arguments], input=input_data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"Docker {arguments[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def container_details():
    container_id = docker(*COMPOSE, "ps", "-q", "cowrie").decode().strip()
    require(container_id and "\n" not in container_id, "Expected one running Cowrie container")
    return json.loads(docker("inspect", container_id))[0]


def check_isolation(container, network_name, image_id):
    host = container["HostConfig"]
    networks = container["NetworkSettings"]["Networks"]
    require(container["State"]["Running"], "Cowrie must be running")
    require(container["Image"] == image_id, "Cowrie is not using the locally pinned image")
    require(set(networks) == {network_name}, "Cowrie is attached to an unexpected network")
    require(
        not host["PortBindings"] and not host["PublishAllPorts"] and not host["Privileged"],
        "Cowrie has unexpected port bindings or privileges",
    )
    require(
        container["Config"]["User"] == "999:999" and host["ReadonlyRootfs"], "Cowrie user or filesystem controls differ"
    )
    require(host["CapDrop"] == ["ALL"] and not host["CapAdd"], "Cowrie capability controls differ")
    require("no-new-privileges:true" in host["SecurityOpt"], "Cowrie privilege escalation control differs")
    require(host["Dns"] == ["127.0.0.1"], "Cowrie DNS control differs")
    require(
        host["Memory"] == host["MemorySwap"] == 512 * 1024**2 and host["NanoCpus"] == 500_000_000,
        "Cowrie resource limits differ",
    )
    require(host["PidsLimit"] == 128 and not host["Devices"], "Cowrie process or device controls differ")
    require(
        set(host["Tmpfs"]) == {"/tmp"}
        and set(host["Tmpfs"]["/tmp"].split(",")) == {"size=16m", "mode=1777", "noexec", "nosuid", "nodev"},
        "Cowrie temporary filesystem controls differ",
    )
    require(host["RestartPolicy"]["Name"] == "no", "Cowrie restart policy differs")
    expected_mounts = {
        ("volume", "/cowrie/cowrie-git/etc", True),
        ("volume", "/cowrie/cowrie-git/var", True),
        ("volume", LOG_DIRECTORY, True),
        ("bind", "/cowrie/cowrie-git/etc/cowrie.cfg", False),
        ("bind", "/cowrie/cowrie-git/etc/userdb.txt", False),
    }
    mounts = {(mount["Type"], mount["Destination"], mount["RW"]) for mount in container["Mounts"]}
    require(mounts == expected_mounts, "Cowrie has unexpected or incorrectly protected mounts")
    network = json.loads(docker("network", "inspect", network_name))[0]
    require(
        network["Driver"] == "bridge" and network["Internal"] and not network["EnableIPv6"],
        "Cowrie network is not an IPv4-only internal bridge",
    )
    require(
        network["Options"].get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
        and network["Options"].get("com.docker.network.bridge.enable_ip_masquerade") == "false",
        "Cowrie gateway controls differ",
    )
    return str(ipaddress.IPv4Address(networks[network_name]["IPAddress"]))


def run_in_cowrie(container_id, source):
    return docker("exec", "-i", container_id, PYTHON, "-", input_data=source.encode())


def read_public_keys(container_id):
    source = f"""from pathlib import Path
for path in sorted(Path({STATE_DIRECTORY!r}).glob('ssh_host_*_key.pub')):
    print(path.read_text().split()[1])
"""
    keys = run_in_cowrie(container_id, source).decode().splitlines()
    require(keys, "Cowrie public host keys are missing")
    return keys


def read_events(container_id):
    source = f"""from pathlib import Path
import sys
for path in sorted(Path({LOG_DIRECTORY!r}).glob('cowrie.json*')):
    if path.is_file():
        sys.stdout.buffer.write(path.read_bytes())
"""
    rows = [row for row in run_in_cowrie(container_id, source).splitlines() if row.strip()]
    # Validate every NDJSON record, including existing and rotated logs.
    for row in rows:
        require(isinstance(json.loads(row), dict), "Cowrie log contains a non-object JSON record")
    return Counter(rows)


def run_client(image, network_name, settings):
    name = "hia-cowrie-stage22-" + uuid.uuid4().hex[:12]
    try:
        result = docker(
            "run",
            "--rm",
            "-i",
            "--pull",
            "never",
            "--name",
            name,
            "--network",
            network_name,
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
            "128m",
            "--memory-swap",
            "128m",
            "--cpus",
            "0.25",
            "--pids-limit",
            "64",
            "--tmpfs",
            "/cowrie/cowrie-git/etc:ro,size=1m,noexec,nosuid,nodev",
            "--tmpfs",
            "/cowrie/cowrie-git/var:ro,size=1m,noexec,nosuid,nodev",
            "--mount",
            f"type=bind,source={LAB / 'ssh_lab_client.py'},target=/lab-client.py,readonly",
            "--entrypoint",
            PYTHON,
            image,
            "/lab-client.py",
            input_data=json.dumps(settings).encode(),
            timeout=35,
        )
        return json.loads(result)
    finally:
        remaining = docker("ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}").decode().splitlines()
        if name in remaining:
            docker("rm", "-f", name)
        require(
            name not in docker("ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}").decode().splitlines(),
            "Temporary client container was not removed",
        )


def verify_session(container_id, baseline, settings, client):
    deadline = time.monotonic() + 10
    while True:
        current = read_events(container_id)
        require(not baseline - current, "Existing events disappeared during the test")
        new_events = [json.loads(row) for row in (current - baseline).elements()]
        session_events = [event for event in new_events if event.get("src_ip") == client["client_ip"]]
        if any(event.get("eventid") == "cowrie.session.closed" for event in session_events):
            break
        require(time.monotonic() < deadline, "Timed out waiting for the SSH session to close in the JSON log")
        time.sleep(0.25)

    matching = {
        event_id: [event for event in session_events if event.get("eventid") == event_id]
        for event_id in REQUIRED_EVENTS
    }
    require(
        all(len(events) == 1 for events in matching.values()), "Expected exactly one of each required session event"
    )
    failed = matching["cowrie.login.failed"][0]
    success = matching["cowrie.login.success"][0]
    require(failed.get("username") == success.get("username") == settings["username"], "Unexpected login username")
    require(failed.get("password") == settings["password"] + "-invalid", "Failed login password differs")
    require(success.get("password") == settings["password"], "Successful login password differs")
    session_ids = {event.get("session") for event in session_events}
    require(
        len(session_ids) == 1 and None not in session_ids and "" not in session_ids,
        "Session identifiers do not correlate",
    )
    require(all(event.get("protocol") == "ssh" for event in session_events), "Unexpected session protocol")
    ordered = sorted(session_events, key=lambda event: event["timestamp"])
    require(
        [event["eventid"] for event in ordered if event["eventid"] in REQUIRED_EVENTS] == list(REQUIRED_EVENTS),
        "Required events are out of order",
    )
    return current, ordered


def volume_names(container):
    return {mount["Destination"]: mount["Name"] for mount in container["Mounts"] if mount["Type"] == "volume"}


def wait_for_ssh(container_id):
    source = """from pathlib import Path
for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
    fields = line.split()
    if int(fields[1].rsplit(':', 1)[1], 16) == 2222 and fields[3] == '0A':
        print('ready')
        break
"""
    deadline = time.monotonic() + 20
    while run_in_cowrie(container_id, source).strip() != b"ready":
        require(time.monotonic() < deadline, "Cowrie SSH listener did not return after recreation")
        time.sleep(0.5)


def main():
    configuration = json.loads(docker(*COMPOSE, "config", "--format", "json"))
    image = configuration["services"]["cowrie"]["image"]
    network = configuration["networks"]["cowrie_lab"]["name"]
    image_id = json.loads(docker("image", "inspect", image))[0]["Id"]
    before = container_details()
    address = check_isolation(before, network, image_id)
    volumes = volume_names(before)
    require(len(volumes) == 3 and LOG_DIRECTORY in volumes, "Expected the three named Cowrie volumes")
    baseline = read_events(before["Id"])
    keys = read_public_keys(before["Id"])
    userdb = [
        line for line in (LAB / "userdb.lab.txt").read_text().splitlines() if line.strip() and not line.startswith("#")
    ]
    require(len(userdb) == 1, "Expected one synthetic laboratory credential")
    username, _, password = userdb[0].split(":", 2)
    settings = {"address": address, "username": username, "password": password, "host_keys": keys}

    print(f"Pre-test events: {sum(baseline.values())}", flush=True)
    client = run_client(image, network, settings)
    print(
        f"SSH client: {client['password_attempts']} password attempts, authenticated={client['authenticated']}, "
        f"peak RSS={client['peak_rss_kib'] / 1024:.1f} MiB, temporary container removed",
        flush=True,
    )
    before_recreate, events = verify_session(before["Id"], baseline, settings, client)
    print(f"Verified session {events[0]['session']} from {client['client_ip']}", flush=True)
    for event in events:
        print(f"  {event['timestamp']} {event['eventid']}", flush=True)

    print("Recreating Cowrie while retaining named volumes...", flush=True)
    docker(*COMPOSE, "up", "-d", "--force-recreate", "--pull", "never", "--no-deps", "cowrie", timeout=90)
    after = container_details()
    require(before["Id"] != after["Id"], "Cowrie was not recreated")
    check_isolation(after, network, image_id)
    require(volume_names(after) == volumes, "Cowrie named volumes changed during recreation")
    wait_for_ssh(after["Id"])
    require(read_public_keys(after["Id"]) == keys, "Cowrie SSH host keys changed during recreation")
    persisted = read_events(after["Id"])
    require(not before_recreate - persisted, "JSON records were lost during recreation")

    print(f"Container ID: {before['Id'][:12]} -> {after['Id'][:12]}")
    print(
        f"Persistence: {sum(before_recreate.values())} of {sum(before_recreate.values())} existing JSON records retained"
    )
    print(f"Total JSON records after recreation: {sum(persisted.values())}")
    print("All three named volumes, SSH host keys and Cowrie isolation controls retained")
    print("Cowrie SSH listener is running after recreation")
    print(
        docker("stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", after["Id"]).decode().strip()
    )
    print("Stage 2.2 verification passed")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        sys.exit(1)
