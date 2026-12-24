"""Check starting, stopping, creating and removing honeypots from the website, on the disposable copy of lab.py.

  python infrastructure/validation/lab.py up
  python infrastructure/validation/manage_honeypots.py stop       HM-FR-07: stop, start and restart a honeypot
  python infrastructure/validation/manage_honeypots.py create     HM-FR-08: create, use, assess and remove honeypots from every template
  python infrastructure/validation/manage_honeypots.py failures   HM-FR-09: what remains when something goes wrong, and laboratory honeypots
  python infrastructure/validation/lab.py down

Requests go through the real website API and are carried out by the real runner, with the copy's own project name, volumes and passwords.
"""

import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

import lab
from lab import CLIENT, PROJECT, PYTHON, URL, WORK, ROOT, docker_names, name, run, sql

sys.path.insert(0, str(ROOT / "infrastructure" / "assurance"))
import assess  # noqa: E402

manage = assess.manage
COPY = manage.Lab(
    project=PROJECT,
    image=lab.BACKEND,
    infrastructure=lab.LAB,
    files=("compose.yaml", "compose.dual.yaml", "validation/compose.override.yaml"),
)
FIRST = {"cowrie-lab": "cowrie", "opencanary-lab": "opencanary"}


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


class Site:
    def __init__(self):
        self.headers = {"Content-Type": "application/json"}
        answer, cookie = self.send(
            "POST",
            "/auth/sign-in",
            {"username": "validation", "password": (WORK / "web-password").read_text()},
            whole=True,
        )
        self.headers.update({"Cookie": cookie.split(";")[0], "X-CSRF-Token": answer["csrfToken"]})

    def send(self, method, path, body=None, whole=False):
        request = urllib.request.Request(
            f"{URL}/api/v1{path}",
            method=method,
            headers=self.headers,
            data=None if body is None else json.dumps(body).encode(),
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                answer = json.load(response)
                return (answer, response.headers["Set-Cookie"]) if whole else answer
        except urllib.error.HTTPError as error:
            return json.load(error)

    def honeypot(self, instance_id):
        return next(
            (item for item in self.send("GET", "/honeypots")["items"] if item["instanceId"] == instance_id), None
        )

    def ask(self, instance_id, action, expected="succeeded"):
        operation = self.send("POST", f"/honeypots/{instance_id}/operations", {"action": action})
        require(operation.get("state") == "pending", f"{action} was refused: {operation}")
        return self.carried_out(operation, expected)

    def create(self, template, title, expected="succeeded"):
        operation = self.send("POST", "/honeypots", {"template": template, "name": title})
        require(operation.get("state") == "pending", f"creation was refused: {operation}")
        return self.carried_out(operation, expected)

    def carried_out(self, operation, expected):
        started = time.monotonic()
        require(manage.waiting(COPY)[0], "the runner does not see the request")
        manage.process_operations(COPY)
        result = next(
            item
            for item in self.send("GET", "/honeypot-operations")["items"]
            if item["operationId"] == operation["operationId"]
        )
        require(result["state"] == expected, f"{operation['action']} ended as {result}")
        print(
            f"  {operation['action']} {operation['instanceId']}: {result['state']}{' (' + result['reason'] + ')' if result['reason'] else ''}, {time.monotonic() - started:.0f} s",
            flush=True,
        )
        return result


def visit(host, network, port, send=b""):
    source = f"import socket;s=socket.create_connection(({host!r},{port}),5);s.sendall({send!r});print(s.recv(200));s.close()"
    return (
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                f"{PROJECT}_{network}",
                "--memory",
                "64m",
                "--entrypoint",
                PYTHON["cowrie"],
                CLIENT,
                "-c",
                source,
            ],
            capture_output=True,
        ).returncode
        == 0
    )


def events(source):
    return sql(f"SELECT count(*) AS n FROM hia.raw_events WHERE source_id = '{source}'")["n"]


def wait_events(source, more_than, seconds=40):
    deadline = time.monotonic() + seconds
    while events(source) <= more_than:
        require(time.monotonic() < deadline, f"no new event of {source} was stored")
        time.sleep(1)


def repeated():
    return sql(
        "SELECT count(*) AS n FROM (SELECT 1 FROM hia.raw_events GROUP BY source_id, raw_event::text HAVING count(*) > 1) x"
    )["n"]


def stopping(site):
    require(site.honeypot("cowrie-lab")["status"] in ("unknown", "available"), "unexpected first status")
    site.ask("cowrie-lab", "stop")
    require(
        site.honeypot("cowrie-lab")["status"] == "stopped" and not visit("cowrie", "cowrie_lab", 2222),
        "the honeypot is not stopped",
    )
    before = events("opencanary-lab")
    require(
        visit("opencanary", "opencanary_lab", 8080, b"GET /index.html HTTP/1.0\r\n\r\n"),
        "the other honeypot does not answer",
    )
    wait_events("opencanary-lab", before)
    require(
        "cowrie" not in manage.wanted(COPY)[0] and "fluent-bit-ingestion" in manage.wanted(COPY)[0],
        "a restart of the laboratory would start it",
    )
    before = events("cowrie-lab")
    site.ask("cowrie-lab", "start")
    require(
        site.honeypot("cowrie-lab")["status"] == "available" and visit("cowrie", "cowrie_lab", 2222),
        "the honeypot did not start",
    )
    wait_events("cowrie-lab", before)
    started = run("docker", "inspect", name("cowrie"), "--format", "{{.State.StartedAt}}")
    site.ask("cowrie-lab", "restart")
    require(
        run("docker", "inspect", name("cowrie"), "--format", "{{.State.StartedAt}}") != started, "it was not restarted"
    )
    require(repeated() == 0, "events were stored twice")
    print("HM-FR-07 PASS: stopped, started and restarted; the other honeypot kept working and nothing was stored twice")


def hardening(service):
    found = json.loads(run("docker", "inspect", name(service), "--format", "{{json .HostConfig}}"))
    return {
        key: found[key]
        for key in (
            "Privileged",
            "ReadonlyRootfs",
            "CapDrop",
            "CapAdd",
            "SecurityOpt",
            "Memory",
            "MemorySwap",
            "NanoCpus",
            "PidsLimit",
            "PortBindings",
            "RestartPolicy",
            "Tmpfs",
            "Dns",
        )
    }


def use(site, instance_id, services):
    """Visits, what it can reach, and a full assessment."""
    honeypot = site.honeypot(instance_id)
    require(
        honeypot["status"] == "available" and [s["name"] for s in honeypot["expectedServices"]] == services,
        f"unexpected honeypot {honeypot}",
    )
    require(
        hardening(instance_id) == hardening(FIRST[f"{honeypot['honeypotType']}-lab"])
        and hardening(f"{instance_id}-collector")["CapDrop"] == ["ALL"],
        "its limits differ from the laboratory honeypot",
    )
    before = events(instance_id)
    for service in honeypot["expectedServices"]:
        require(
            visit(instance_id, instance_id, service["port"], b"GET /index.html HTTP/1.0\r\n\r\n"),
            f"{service['name']} does not answer",
        )
    # A connection without a login is not logged by the file server.
    if services != ["ftp"]:
        wait_events(instance_id, before)
    source = (
        "import socket\nfor h,p in [('postgres',5432),('rabbitmq',5672),('backend-ingestion',8443),('web-api',3100),('cowrie',2222),('1.1.1.1',443)]:\n"
        " try:\n  socket.create_connection((h,p),2);print(h)\n except OSError: pass"
    )
    require(
        not run("docker", "exec", name(instance_id), PYTHON[honeypot["honeypotType"]], "-c", source),
        "the honeypot reaches another service",
    )
    report = assess.assess(COPY, instance_id)
    failed = [f"{c['checkId']}: {c['status']} {c['findings']}" for c in report["checks"] if c["status"] != "Passed"]
    require(
        report["overallResult"] == "Passed" and len(report["checks"]) == 15, f"assessment of {instance_id}: {failed}"
    )
    print(
        f"  {instance_id}: visited, isolated, same limits as the laboratory honeypot, assessment passed 15 of 15",
        flush=True,
    )


def gone(instance_id):
    left = docker_names("ps", instance_id) + docker_names("volume", instance_id) + docker_names("network", instance_id)
    sources = {source["id"] for source in json.loads((lab.LAB / "ingestion/secrets/sources-dual.json").read_text())}
    require(
        not left
        and instance_id not in sources
        and not (COPY.instances / instance_id).exists()
        and not (lab.LAB / f"ingestion/secrets/honeypots/{instance_id}.conf").exists(),
        f"left behind: {left}",
    )


def creating(site):
    for instance_id in COPY.added():
        site.ask(instance_id, "remove")
    # Events keep arriving while the backend restarts for each change.
    identity = f"manage-{secrets.token_hex(4)}"
    writer = lab.write(identity, 5, 300)
    first = site.create("ssh-server", "Reception (test)")["instanceId"]
    second = site.create("file-server", "Shared files")["instanceId"]
    for refused, code in ((("web-server", "Third"), "honeypot_limit_reached"),):
        answer = site.send("POST", "/honeypots", {"template": refused[0], "name": refused[1]})
        require(answer == {"error": code}, f"expected {code}, got {answer}")
    use(site, first, ["ssh"])
    use(site, second, ["ftp"])
    token = next(
        line.split()[1]
        for line in run(
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "-v",
            f"{lab.LAB / 'ingestion/secrets/honeypots'}:/s:ro",
            "--entrypoint",
            PYTHON["cowrie"],
            CLIENT,
            "-c",
            f"print(open('/s/{second}.conf').read())",
        ).splitlines()
        if line.split()[:1] == ["HTTP_Passwd"]
    )
    require(deliver(second, token) == 200, "its own password is not accepted")
    stored = events(second)
    site.ask(second, "remove")
    gone(second)
    require(events(second) >= stored and site.honeypot(second) is None, "events disappeared with the honeypot")
    require(
        second in [h["instanceId"] for h in site.send("GET", "/honeypots")["removed"]]
        and deliver(second, token) == 401,
        "the removed honeypot is still known",
    )
    third = site.create("web-and-file-server", "Office")["instanceId"]
    use(site, third, ["http", "ftp"])
    site.ask(first, "remove")
    gone(first)
    fourth = site.create("web-server", "Intranet")["instanceId"]
    use(site, fourth, ["http"])
    output, errors = writer.communicate(timeout=300)
    require(writer.returncode == 0, errors)
    sent = json.loads(output)["sent"]
    lab.settle(identity, sent)
    result = lab.report(identity, sent)
    print(
        f"  During these changes: sent {sent}, stored {result['stored']}, missing {result['missing']['count']}, duplicates {result['duplicates']}, latest after {result['max']} s",
        flush=True,
    )
    require(result["missing"]["count"] == 0 and result["duplicates"] == 0, "events were lost or repeated")
    for instance_id in (third, fourth):
        site.ask(instance_id, "remove")
        gone(instance_id)
    print("HM-FR-08 PASS: all four templates; removed honeypots left nothing but their events")


def deliver(instance_id, password):
    """The backend's answer to one event sent with a collector's password."""
    source = (
        "const https=require('https'),fs=require('fs');let p='';process.stdin.on('data',c=>p+=c).on('end',()=>{const [u,w]=JSON.parse(p);const r=https.request({host:'backend-ingestion',port:8443,path:'/api/v1/ingestion/events',method:'POST',"
        "ca:fs.readFileSync('/ca.pem'),auth:u+':'+w,headers:{'Content-Type':'application/json'}},a=>{console.log(a.statusCode);a.resume()});r.end(JSON.stringify([{raw_event:JSON.stringify({logtype:1000,logdata:{test:require('crypto').randomUUID()}})}]))})"
    )
    return int(
        run(
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            f"{PROJECT}_ingestion_lab",
            "--memory",
            "96m",
            "--user",
            "0:0",
            "-v",
            f"{lab.LAB / 'ingestion/secrets/tls-v2/ca.pem'}:/ca.pem:ro",
            lab.BACKEND,
            "node",
            "-e",
            source,
            data=json.dumps([instance_id, password]),
        )
    )


def failures(site):
    # A creation that fails or is interrupted leaves nothing behind.
    wait_ready = manage.wait_ready
    manage.wait_ready = lambda *_: (_ for _ in ()).throw(manage.Failure("not_ready", "synthetic"))
    failed = site.create("web-server", "Never ready", "failed")["instanceId"]
    manage.wait_ready = wait_ready
    gone(failed)
    require(site.honeypot(failed) is None, "a failed honeypot was registered")
    leftover = COPY.instances / "web-server-dead"
    leftover.mkdir(parents=True)
    (leftover / "unfinished").touch()
    kept = site.create("web-server", "Never ready")["instanceId"]
    gone("web-server-dead")

    # Events that were not delivered yet stop a removal.
    manage.DELIVERY_SECONDS = 10
    lab.compose("stop", "backend-ingestion")
    require(visit(kept, kept, 8080, b"GET /index.html HTTP/1.0\r\n\r\n"), "no answer")
    before = events(kept)
    require(site.ask(kept, "remove", "failed")["reason"] == "events_waiting", "wrong reason")
    require(manage.state(COPY, kept) == "running" and site.honeypot(kept), "the honeypot did not stay")
    lab.compose("start", "backend-ingestion")
    manage.DELIVERY_SECONDS = 60
    wait_events(kept, before, 60)

    # The laboratory starts and stops it like the others, and respects a stop from the website.
    manage.halt(COPY)
    require(manage.state(COPY, kept) == "exited", "not stopped with the laboratory")
    manage.up(COPY)
    require(manage.state(COPY, kept) == "running", "not started with the laboratory")
    site.ask(kept, "stop")
    manage.halt(COPY)
    manage.up(COPY)
    require(
        manage.state(COPY, kept) == "exited" and manage.state(COPY, f"{kept}-collector") == "running",
        "a stopped honeypot was started",
    )
    site.ask(kept, "remove")
    gone(kept)

    # A laboratory honeypot keeps its data and can come back.
    site.ask("opencanary-lab", "remove")
    require(
        site.honeypot("opencanary-lab") is None
        and manage.state(COPY, "opencanary") == "exited"
        and not {"opencanary", "fluent-bit-opencanary-ingestion"} & set(manage.wanted(COPY)[0]),
        "it is not removed",
    )
    require(COPY.command("register-lab").returncode == 0, "registration failed")
    site.ask("opencanary-lab", "start")
    before = events("opencanary-lab")
    require(visit("opencanary", "opencanary_lab", 8080, b"GET /index.html HTTP/1.0\r\n\r\n"), "no answer")
    wait_events("opencanary-lab", before)
    require(repeated() == 0, "events were stored twice")
    print(
        "HM-FR-09 PASS: failed and interrupted creations cleared, no removal before every event is delivered, laboratory honeypot removed and brought back"
    )


if __name__ == "__main__":
    parts = {"stop": stopping, "create": creating, "failures": failures}
    if len(sys.argv) != 2 or sys.argv[1] not in parts:
        raise SystemExit(__doc__)
    if COPY.command("register-lab").returncode:
        raise SystemExit("The laboratory honeypots could not be registered. Start the copy with: lab.py up")
    parts[sys.argv[1]](Site())
