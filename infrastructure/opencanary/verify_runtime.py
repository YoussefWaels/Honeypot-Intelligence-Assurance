"""Verify OpenCanary HTTP/FTP events, isolation and persistence in the lab."""

from collections import Counter
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid


LAB = Path(__file__).resolve().parent
PROJECT = "hia-cowrie-lab"
COMPOSE = ["compose", "-f", str(LAB.parent / "compose.yaml"), "--project-name", PROJECT, "--profile", "opencanary"]
PYTHON = "/opencanary/.venv/bin/python"
CONFIG_PATH = "/etc/opencanaryd/opencanary.conf"
LOG_DIRECTORY = "/var/tmp"
LOG_NAME = "opencanary.json"
STARTUP_MESSAGES = (
    "Added service from class CanaryFTP in opencanary.modules.ftp to fake",
    "Added service from class CanaryHTTP in opencanary.modules.http to fake",
    "Canary running!!!",
)
EXPECTED_EVENTS = {"redirect": (3003, 8080), "page": (3000, 8080), "login": (3001, 8080), "ftp": (2000, 2121)}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def docker(*arguments, input_data=None, timeout=45):
    result = subprocess.run(["docker", *arguments], input=input_data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"Docker {arguments[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def inspect_container():
    container_id = docker(*COMPOSE, "ps", "-q", "opencanary").decode().strip()
    require(container_id and "\n" not in container_id, "Expected one running OpenCanary container")
    return json.loads(docker("inspect", container_id))[0]


def run_in_canary(container_id, source):
    return docker("exec", "-i", container_id, PYTHON, "-B", "-", input_data=source.encode())


def phase2_resources():
    """Snapshot project container identities/states and named resources."""
    containers = docker(
        "ps",
        "-a",
        "--filter",
        f"label=com.docker.compose.project={PROJECT}",
        "--format",
        '{{.ID}} {{.Label "com.docker.compose.service"}} {{.State}}',
    )
    other = sorted(row for row in containers.decode().splitlines() if row.split()[1] != "opencanary")
    volumes = docker("volume", "ls", "--filter", f"label=com.docker.compose.project={PROJECT}", "--format", "{{.Name}}")
    networks = docker(
        "network", "ls", "--filter", f"label=com.docker.compose.project={PROJECT}", "--format", "{{.ID}} {{.Name}}"
    )
    return other, sorted(volumes.splitlines()), sorted(networks.splitlines())


def check_isolation(container, configuration, image_id):
    service = configuration["services"]["opencanary"]
    network_name = configuration["networks"]["opencanary_lab"]["name"]
    volume_name = configuration["volumes"]["opencanary_logs"]["name"]
    host = container["HostConfig"]
    networks = container["NetworkSettings"]["Networks"]
    require(
        container["State"]["Running"] and not container["State"]["OOMKilled"], "OpenCanary is stopped or OOM-killed"
    )
    require(container["Image"] == image_id, "OpenCanary is not using the pinned image")
    require(
        container["Config"]["Entrypoint"] == service["entrypoint"] and container["Config"]["Cmd"] == service["command"],
        "OpenCanary launcher differs",
    )
    require(
        set(networks) == {network_name} and host["NetworkMode"] == network_name,
        "OpenCanary is attached to an unexpected network",
    )
    require(
        not host["PortBindings"] and not host["PublishAllPorts"] and not host["Privileged"],
        "OpenCanary has unexpected port bindings or privileges",
    )
    require(
        container["Config"]["User"] == "65534:65534" and host["ReadonlyRootfs"],
        "OpenCanary user or root filesystem controls differ",
    )
    require(
        host["CapDrop"] == ["ALL"]
        and not host["CapAdd"]
        and not host["Devices"]
        and not host.get("DeviceRequests")
        and not host.get("DeviceCgroupRules"),
        "OpenCanary capability or device controls differ",
    )
    require(
        "no-new-privileges:true" in host["SecurityOpt"] and host["Dns"] == ["127.0.0.1"],
        "OpenCanary DNS or privilege escalation controls differ",
    )
    require(
        host["Memory"] == host["MemorySwap"] == 256 * 1024**2
        and host["NanoCpus"] == 250_000_000
        and host["PidsLimit"] == 64,
        "OpenCanary resource limits differ",
    )
    require(
        set(host["Tmpfs"]) == {"/tmp"}
        and set(host["Tmpfs"]["/tmp"].split(",")) == {"size=8m", "mode=1777", "noexec", "nosuid", "nodev"}
        and host["RestartPolicy"]["Name"] == "no",
        "OpenCanary tmpfs or restart policy differs",
    )
    mounts = {(mount["Type"], mount["Destination"], mount["RW"], mount.get("Name")) for mount in container["Mounts"]}
    require(
        mounts == {("volume", LOG_DIRECTORY, True, volume_name), ("bind", CONFIG_PATH, False, None)},
        "OpenCanary has unexpected or incorrectly protected mounts",
    )
    network = json.loads(docker("network", "inspect", network_name))[0]
    require(
        network["Driver"] == "bridge" and network["Internal"] and not network["EnableIPv6"],
        "OpenCanary network is not an IPv4-only internal bridge",
    )
    require(
        network["Options"].get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
        and network["Options"].get("com.docker.network.bridge.enable_ip_masquerade") == "false",
        "OpenCanary gateway controls differ",
    )
    require(set(network["Containers"]) == {container["Id"]}, "Run verification with no other lab clients")
    require(
        not networks[network_name]["Gateway"] and not networks[network_name]["GlobalIPv6Address"],
        "OpenCanary has an unexpected gateway or global IPv6 address",
    )
    return str(ipaddress.IPv4Address(networks[network_name]["IPAddress"]))


def runtime_state(container_id):
    source = r"""
import errno, json, socket
from pathlib import Path
status = dict(line.split(":", 1) for line in Path("/proc/1/status").read_text().splitlines() if ":" in line)
listeners = []
for protocol in ("tcp", "tcp6", "udp", "udp6"):
    for line in Path("/proc/net/" + protocol).read_text().splitlines()[1:]:
        fields = line.split()
        if protocol.startswith("tcp") and fields[3] != "0A":
            continue
        address, port = fields[1].split(":")
        # Docker's embedded DNS listeners on 127.0.0.11 are namespace-local.
        if address != "0B00007F" or fields[7] != "0":
            listeners.append([protocol, address, int(port, 16), int(fields[7])])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    # UDP connect selects a route without transmitting application data.
    try:
        probe.connect(("192.0.2.1", 443))
        route_denied = False
    except OSError as error:
        route_denied = error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH)
print(json.dumps({"uid": status["Uid"].split(), "gid": status["Gid"].split(),
                  "caps": [int(status[key], 16) for key in ("CapEff", "CapPrm", "CapBnd")],
                  "no_new_privs": status["NoNewPrivs"].strip(), "listeners": listeners,
                  "default_route": any(line.split()[1] == "00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:]),
                  "route_denied": route_denied, "config": json.loads(Path("/etc/opencanaryd/opencanary.conf").read_text())}))
"""
    return json.loads(run_in_canary(container_id, source))


def wait_for_runtime(container_id):
    expected = {("tcp", "00000000", 8080, 65534), ("tcp", "00000000", 2121, 65534)}
    deadline = time.monotonic() + 25
    while True:
        state = runtime_state(container_id)
        require(
            state["uid"] == state["gid"] == ["65534"] * 4
            and state["caps"] == [0, 0, 0]
            and state["no_new_privs"] == "1",
            "Actual OpenCanary process privileges differ",
        )
        require(not state["default_route"] and state["route_denied"], "External route is available")
        require(
            state["config"] == json.loads((LAB / "opencanary.conf").read_text()),
            "Mounted OpenCanary configuration differs",
        )
        listeners = {tuple(listener) for listener in state["listeners"]}
        require(listeners <= expected, "Unexpected application listener found")
        if listeners == expected:
            return
        require(time.monotonic() < deadline, "HTTP and FTP listeners did not become ready")
        time.sleep(0.5)


def read_events(container_id):
    # Read rotated files oldest first so retention is checked in exact byte order.
    source = f"""from pathlib import Path
import sys
directory = Path({LOG_DIRECTORY!r})
paths = [directory / name for name in ({LOG_NAME + ".3"!r}, {LOG_NAME + ".2"!r}, {LOG_NAME + ".1"!r}, {LOG_NAME!r})]
if paths[0].exists() and paths[-1].stat().st_size >= 10 * 1024**2 - 65536:
    raise RuntimeError("Existing log history is close to rotation eviction; preserve it before testing")
for path in paths:
    if path.is_file():
        sys.stdout.buffer.write(path.read_bytes())
"""
    data = run_in_canary(container_id, source)
    require(data.endswith(b"\n"), "Expected a complete OpenCanary event log")
    rows = data.splitlines(keepends=True)
    for index, row in enumerate(rows, start=1):
        try:
            event = json.loads(row)
        except ValueError:
            raise RuntimeError(f"OpenCanary log record {index} is not valid JSON") from None
        require(isinstance(event, dict), f"OpenCanary log record {index} is not a JSON object")
    return rows


def added_events(before, after):
    require(after[: len(before)] == before, "Existing event log bytes or order changed")
    return [json.loads(row) for row in after[len(before) :]]


def run_client(image, network_name, address, marker):
    name = "hia-opencanary-stage32-" + marker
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
            "65534:65534",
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
            "0.25",
            "--pids-limit",
            "32",
            "--entrypoint",
            PYTHON,
            image,
            "-B",
            "-",
            address,
            marker,
            input_data=(LAB / "lab_client.py").read_bytes(),
            timeout=45,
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


def check_timestamps(event, started, finished):
    for key in ("utc_time", "local_time", "local_time_adjusted"):
        timestamp = datetime.strptime(event[key], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        require(
            started - timedelta(seconds=2) <= timestamp <= finished + timedelta(seconds=2),
            f"Event {key} is outside the expected UTC window",
        )


def verify_protocols(container, configuration, image, address, baseline):
    marker = uuid.uuid4().hex[:12]
    network_name = configuration["networks"]["opencanary_lab"]["name"]
    client = run_client(image, network_name, address, marker)
    require(
        client["redirect"]["status"] == 302
        and (client["redirect"]["location"] or "").endswith("/index.html")
        and client["page"]["status"] == client["login"]["status"] == 200,
        "Unexpected HTTP response status or redirect",
    )
    require(
        client["ftp"]["banner"] == "220" and client["ftp"]["status"] == "530",
        "FTP did not return the expected greeting and login denial",
    )
    started = datetime.fromisoformat(client["started"])
    finished = datetime.fromisoformat(client["finished"])
    current = read_events(container["Id"])
    events = added_events(baseline, current)
    require(len(events) == len(EXPECTED_EVENTS), "Expected exactly four new protocol events; keep the lab idle")
    subnet = ipaddress.IPv4Network(
        f"{address}/{container['NetworkSettings']['Networks'][network_name]['IPPrefixLen']}", strict=False
    )
    for event, (request, (event_type, port)) in zip(events, EXPECTED_EVENTS.items()):
        connection = client[request]
        require(
            event["node_id"] == "opencanary-lab" and type(event["logtype"]) is int and event["logtype"] == event_type,
            "Unexpected event node ID or type/order",
        )
        source = ipaddress.IPv4Address(connection["source"])
        require(
            source in subnet
            and str(source) != address
            and event["src_host"] == str(source)
            and event["src_port"] == connection["port"]
            and event["dst_host"] == address
            and event["dst_port"] == port,
            "Event addresses or ports differ from the client connection",
        )
        check_timestamps(event, started, finished)
        logdata = event["logdata"]
        if request != "ftp":
            require(
                logdata["USERAGENT"] == "hia-stage32-" + marker
                and logdata["PATH"] == ("/" if request == "redirect" else "/index.html"),
                "HTTP event request metadata differs",
            )
        if request in ("login", "ftp"):
            require(
                logdata["USERNAME"] == "hia-stage32-" + marker
                and logdata["PASSWORD"] == "synthetic-hia-stage32-" + marker,
                "Synthetic login event credentials differ",
            )
        print(f"  {event['utc_time']} type={event_type} {source}:{event['src_port']} -> {address}:{port}")
    print(
        f"HTTP 302/200/200, FTP 530; four exact events; client peak RSS {client['peak_rss_kib'] / 1024:.2f} MiB; client removed",
        flush=True,
    )
    return current


def verify_startup(container, before, after):
    events = added_events(before, after)
    require(len(events) == len(STARTUP_MESSAGES), "Expected three additional startup events")
    started = datetime.fromisoformat(container["State"]["StartedAt"].replace("Z", "+00:00"))
    finished = datetime.now(timezone.utc)
    for event, message in zip(events, STARTUP_MESSAGES):
        require(
            event["logtype"] == 1001
            and event["node_id"] == "opencanary-lab"
            and event["logdata"] == {"msg": {"logdata": message}},
            "Unexpected startup event",
        )
        require(
            event["src_host"] == event["dst_host"] == "" and event["src_port"] == event["dst_port"] == -1,
            "Startup event unexpectedly has peer addresses or ports",
        )
        check_timestamps(event, started, finished)
    print(
        f"Persistence: {len(before)}/{len(before)} existing records retained byte-for-byte; {len(events)} additional startup events (1001)",
        flush=True,
    )


def resource_sample(container_id):
    result = json.loads(docker("stats", "--no-stream", "--format", "{{json .}}", container_id))
    require(
        float(result["MemPerc"].rstrip("%")) <= 100 and int(result["PIDs"]) <= 64,
        "Memory or process usage exceeded the configured limit",
    )
    require(float(result["CPUPerc"].rstrip("%")) <= 25, "Idle CPU sample exceeded the configured limit")
    print(f"Resources: {result['MemUsage']}, CPU {result['CPUPerc']}, PIDs {result['PIDs']}", flush=True)


def main():
    configuration = json.loads(docker(*COMPOSE, "config", "--format", "json"))
    image = configuration["services"]["opencanary"]["image"]
    image_id = json.loads(docker("image", "inspect", image))[0]["Id"]
    existing_resources = phase2_resources()
    before = inspect_container()
    address = check_isolation(before, configuration, image_id)
    wait_for_runtime(before["Id"])
    baseline = read_events(before["Id"])
    print(
        f"Pre-test records: {len(baseline)}; types {dict(sorted(Counter(json.loads(row)['logtype'] for row in baseline).items()))}",
        flush=True,
    )
    print("Pre-recreation HTTP/FTP test", flush=True)
    before_recreation = verify_protocols(before, configuration, image, address, baseline)
    resource_sample(before["Id"])
    print("Recreating only OpenCanary while retaining its named volume...", flush=True)
    docker(*COMPOSE, "up", "-d", "--force-recreate", "--pull", "never", "--no-deps", "opencanary", timeout=90)
    after = inspect_container()
    require(before["Id"] != after["Id"], "OpenCanary was not recreated")
    address = check_isolation(after, configuration, image_id)
    wait_for_runtime(after["Id"])
    persisted = read_events(after["Id"])
    verify_startup(after, before_recreation, persisted)
    print(f"Container ID: {before['Id'][:12]} -> {after['Id'][:12]}")
    print("Post-recreation HTTP/FTP test", flush=True)
    final = verify_protocols(after, configuration, image, address, persisted)
    resource_sample(after["Id"])
    final_container = inspect_container()
    require(final_container["Id"] == after["Id"], "OpenCanary was unexpectedly recreated during verification")
    check_isolation(final_container, configuration, image_id)
    require(phase2_resources() == existing_resources, "Other Compose containers, networks or volumes changed")
    print(
        f"Final records: {len(final)}; types {dict(sorted(Counter(json.loads(row)['logtype'] for row in final).items()))}"
    )
    print(
        "Original named volume, isolated listeners, runtime privileges, no external route and Phase 2 resources verified"
    )
    print("Stage 3.2 verification passed; OpenCanary remains running")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        sys.exit(1)
