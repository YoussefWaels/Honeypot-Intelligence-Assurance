"""Exercise the real worker process in the isolated project: detection, recovery and message quarantine.

Requires the isolated postgres and rabbitmq services, already migrated. Adds uniquely named
synthetic records there and never contacts the operational project. The second burst needs a
real 60-second quiet gap, so a run takes roughly three minutes. Payloads are never printed.
"""

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "demo"))
import break_in  # noqa: E402

PROJECT = "hia-phase75-isolated"
COMPOSE = ["compose", "-f", str(HERE / "compose.yaml"), "--project-name", PROJECT, "--profile", "worker"]
PG, MQ, WORKER, COWRIE = (f"{PROJECT}-{name}-1" for name in ("postgres", "rabbitmq", "worker", "cowrie"))
CLIENT = f"{PROJECT}-client"
PYTHON = "/cowrie/cowrie-env/bin/python3"
LOG = "/cowrie/cowrie-git/var/log/cowrie/cowrie.json"
RUN = uuid.uuid4().hex[:12]
SOURCE, CANARY, HISTORY, SKEWED, BREAK_IN = (
    f"phase75-{name}-{RUN}" for name in ("worker-cowrie", "worker-canary", "history", "skewed", "break-in")
)
QUEUE, EXCHANGE = "hia.raw.events", "hia.raw.exchange"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def docker(*args, data=None, check=True, timeout=90):
    result = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"docker {args[0]} failed: {result.stderr.decode(errors='replace')[-600:]}")
    return result.stdout.decode()


def sql(query):
    return docker(
        "exec", "-i", PG, "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "hia_admin", "-d", "hia", data=query.encode()
    ).strip()


def node(source, value):
    return docker(
        "exec",
        "-i",
        CLIENT,
        "node",
        "--input-type=module",
        "-e",
        "import { readFileSync } from 'node:fs'; const input = JSON.parse(readFileSync(0, 'utf8'));" + source,
        data=json.dumps(value).encode(),
    )


def wait(label, test, seconds=40):
    deadline = time.monotonic() + seconds
    while not test():
        require(time.monotonic() < deadline, f"Timed out: {label}")
        time.sleep(0.5)


def publish(messages):
    node(
        """import { connect } from 'amqplib';
      const c = await connect('amqp://phase75-test:phase75-synthetic-broker@rabbitmq:5672/hia');
      const ch = await c.createConfirmChannel();
      await ch.assertExchange('hia.raw.exchange', 'direct', { durable: true });
      await ch.assertQueue('hia.raw.events', { durable: true });
      await ch.bindQueue('hia.raw.events', 'hia.raw.exchange', 'raw');
      for (const m of input) ch.publish('hia.raw.exchange', 'raw', m.base64 ? Buffer.from(m.base64, 'base64') : Buffer.from(JSON.stringify(m)),
        { persistent: true, messageId: m.base64 ? m.messageId : m.eventId });
      await ch.waitForConfirms(); await c.close();""",
        messages,
    )


def envelope(source, kind, raw, received=None):
    received = received or datetime.now(timezone.utc)
    return {
        "version": 1,
        "eventId": str(uuid.uuid4()),
        "sourceId": source,
        "sourceType": kind,
        "receivedAt": received.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "rawEvent": raw,
    }


def in_ids(messages):
    return ",".join(f"'{m['eventId']}'" for m in messages)


def analyzed(messages):
    return int(
        sql(
            f"SELECT count(*) FROM hia.normalized_events WHERE analysis_pending=false AND raw_event_id IN ({in_ids(messages)})"
        )
    ) == len(messages)


def alerts(source=SOURCE):
    return int(sql(f"SELECT count(*) FROM hia.detection_alerts WHERE source_id='{source}'"))


def status():
    out = docker(
        "exec",
        WORKER,
        "node",
        "-e",
        "Promise.all(['ready','analysis'].map(p=>fetch('http://127.0.0.1:3001/'+p).then(async r=>[r.status,await r.json()]))).then(v=>console.log(JSON.stringify(v)))",
        check=False,
    )
    return json.loads(out) if out.strip() else None


def ready():
    value = status()
    return bool(value) and value[0][0] == 200 and value[1][1]["analysis"] == "ready"


def queued():
    rows = [
        r.split("\t")
        for r in docker("exec", MQ, "rabbitmqctl", "-q", "list_queues", "-p", "hia", "name", "messages").splitlines()
    ]
    return next((int(r[1]) for r in rows if r[0] == QUEUE), 0)


def cowrie_python(source):
    # The Cowrie image has no shell or coreutils.
    return docker("exec", COWRIE, PYTHON, "-c", source)


def real_failures(count):
    """Return exact Cowrie JSON log lines for `count` new genuine login failures."""
    read = lambda: [
        r
        for r in cowrie_python(
            f"import os; print(open({LOG!r}).read() if os.path.exists({LOG!r}) else '')"
        ).splitlines()
        if '"cowrie.login.failed"' in r
    ]
    before = len(read())
    details = json.loads(docker("inspect", COWRIE))[0]
    network = f"{PROJECT}_cowrie_lab"
    keys = cowrie_python(
        "import glob; [print(open(p).read().split()[1]) for p in glob.glob('/cowrie/cowrie-git/var/lib/cowrie/ssh_host_*_key.pub')]"
    ).split()
    settings = {
        "address": details["NetworkSettings"]["Networks"][network]["IPAddress"],
        "username": "synthetic",
        "password": "synthetic",
        "host_keys": keys,
        "count": count,
    }
    docker(
        "run",
        "--rm",
        "-i",
        "--pull",
        "never",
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
        "128m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "64",
        "--mount",
        f"type=bind,source={HERE / 'ssh_failures.py'},target=/lab/ssh_failures.py,readonly",
        "--mount",
        f"type=bind,source={HERE.parent / 'cowrie' / 'ssh_lab_client.py'},target=/lab/ssh_lab_client.py,readonly",
        "--entrypoint",
        PYTHON,
        details["Config"]["Image"],
        "/lab/ssh_failures.py",
        data=json.dumps(settings).encode(),
    )
    wait("Cowrie log lines", lambda: len(read()) >= before + count, 10)
    rows = read()[before:]
    require(len(rows) == count, "Unexpected number of Cowrie failures")
    return rows


def verify_break_in():
    """The demo attack of infrastructure/demo/break_in.py, as Cowrie really logs it."""
    read = lambda: [row for row in cowrie_python(f"print(open({LOG!r}).read())").splitlines() if row.strip()]
    before = len(read())
    docker(
        *break_in.command(f"{PROJECT}_cowrie_lab")[1:],
        data=json.dumps({**break_in.account(), "guesses": break_in.GUESSES, "commands": break_in.COMMANDS}).encode(),
    )
    wait("Cowrie log of the break-in", lambda: any(break_in.COMMANDS[-1] in row for row in read()[before:]), 10)
    events = [envelope(BREAK_IN, "cowrie", row) for row in read()[before:]]
    publish(events)
    wait("break-in", lambda: analyzed(events))
    found = sql(
        f"SELECT rule_key || ' ' || severity FROM hia.detection_alerts WHERE source_id='{BREAK_IN}' AND rule_key <> 'several_honeypots' ORDER BY rule_key"
    ).splitlines()
    require(
        found
        == [
            "download_command high",
            "login_accepted medium",
            "login_after_failures high",
            "program_execution high",
            "repeated_failed_authentication medium",
            "system_discovery medium",
            "trace_removal high",
        ],
        f"Break-in alerts differ: {found}",
    )
    texts = sql(f"SELECT string_agg(description, ' ') FROM hia.detection_alerts WHERE source_id='{BREAK_IN}'")
    require(
        not any(text in texts for text in ("wget", "tool.sh", break_in.account()["password"], "synthetic-")),
        "An alert repeats captured text",
    )
    print(f"Genuine break-in, {len(events)} Cowrie events: 7 alerts from 7 rules", flush=True)


def setup():
    require(int(sql("SELECT max(version) FROM hia.schema_migrations")) >= 8, "Isolated database is not migrated")
    users = docker("exec", MQ, "rabbitmqctl", "-q", "list_users")
    if "hia-consumer" not in users:
        docker("exec", MQ, "rabbitmqctl", "-q", "add_user", "hia-consumer", "phase75-synthetic-consumer")
    docker(
        "exec",
        MQ,
        "rabbitmqctl",
        "-q",
        "set_permissions",
        "-p",
        "hia",
        "hia-consumer",
        "^$",
        "^$",
        r"^hia\.raw\.events$",
    )
    docker(*COMPOSE, "run", "-d", "--no-deps", "--name", CLIENT, "--entrypoint", "sleep", "verify", "900")
    publish([])
    require(queued() == 0, "Isolated application queue is not empty")
    docker(*COMPOSE, "up", "-d", "--no-deps", "--pull", "never", "worker", "cowrie")
    wait("worker readiness", ready)
    wait(
        "Cowrie listener",
        lambda: (
            "ready"
            in docker(
                "exec",
                COWRIE,
                PYTHON,
                "-c",
                "print('ready' if any(':08AE ' in l and ' 0A ' in l for l in open('/proc/net/tcp')) else '')",
                check=False,
            )
        ),
    )


def delivery(content, message_id):
    """An arbitrary broker message; content is sent byte for byte."""
    return {"base64": base64.b64encode(content).decode(), "messageId": message_id}


def stored(messages):
    return sql(f"SELECT count(*) FROM hia.raw_events WHERE publication_id IN ({in_ids(messages)})") == str(
        len(messages)
    )


def quarantined():
    return int(sql("SELECT count(*) FROM hia.quarantined_messages"))


def verify_quarantine(existing, canary_raw):
    valid = lambda: envelope(CANARY, "opencanary", canary_raw)
    as_bytes = lambda value: json.dumps(value).encode()
    start = quarantined()
    original = f"SELECT md5(raw_event::text) FROM hia.raw_events WHERE publication_id='{existing['eventId']}'"
    before = sql(original)
    invalid, nul, mismatch = {**valid(), "version": 2}, {**valid(), "rawEvent": "\0"}, valid()
    cases = [
        ("invalid_envelope", delivery(as_bytes(invalid), invalid["eventId"])),
        ("invalid_envelope", delivery(b"\xff\x00{not json " + RUN.encode(), None)),
        ("invalid_envelope", delivery(as_bytes(mismatch), "other-id")),
        ("publication_conflict", delivery(as_bytes({**existing, "rawEvent": "{}"}), existing["eventId"])),
        ("unpersistable_envelope", delivery(as_bytes(nul), nul["eventId"])),
    ]
    later = [valid() for _ in cases]
    publish([m for (_, bad), good in zip(cases, later) for m in (bad, good)])
    wait("valid events after rejected messages", lambda: stored(later) and queued() == 0)
    require(quarantined() == start + len(cases), "Unexpected quarantine count")
    for reason, bad in cases:
        rows = sql(
            f"SELECT reason, quarantined_at IS NOT NULL FROM hia.quarantined_messages WHERE content=decode('{bad['base64']}','base64')"
        )
        require(rows == f"{reason}|t", "Quarantined reason or bytes differ")
    require(sql(original) == before, "A conflict changed the original event")
    state = status()
    require(
        state[0][0] == 200 and state[0][1]["quarantined"] == start + len(cases) and state[1][0] == 200,
        "Status output differs",
    )
    print("5 rejected messages interleaved with 5 valid: exact bytes quarantined, every valid event stored", flush=True)

    publish([bad for _, bad in cases])
    docker("restart", WORKER)
    wait("worker readiness", ready)
    wait("redelivered rejections", lambda: queued() == 0)
    require(quarantined() == start + len(cases), "Redelivery duplicated a quarantine row")
    print("Redelivery and restart: no duplicate quarantine rows", flush=True)

    waiting = lambda: (
        lambda v: bool(v) and v[0][1]["worker"] == "backoff" and v[1][0] == 503 and v[1][1]["analysis"] == "waiting"
    )(status())
    sql("REVOKE INSERT ON hia.quarantined_messages FROM hia_app")
    blocked, after = {**valid(), "version": 3}, valid()
    publish([blocked, after])
    wait("backoff while quarantine is unavailable", waiting)
    require(queued() == 2 and quarantined() == start + len(cases) and not stored([after]), "Message was not retained")
    sql("GRANT INSERT ON hia.quarantined_messages TO hia_app")
    wait("quarantine recovery", lambda: stored([after]) and queued() == 0)
    require(quarantined() == start + len(cases) + 1, "Message was not quarantined after recovery")
    print(
        "Failed quarantine write: message retained, /analysis 503 waiting, both messages completed after recovery",
        flush=True,
    )

    during = valid()
    docker("pause", PG)
    try:
        publish([during])
        # Analysis also loses the database here, so it may report its own backoff instead of waiting.
        wait(
            "backoff during database outage",
            lambda: (lambda v: bool(v) and v[0][1]["worker"] == "backoff" and v[0][0] == v[1][0] == 503)(status()),
            60,
        )
        require(
            int(docker("exec", MQ, "rabbitmqctl", "-q", "list_queues", "-p", "hia", "messages").split()[-1]) == 1,
            "Event was not retained during the database outage",
        )
    finally:
        docker("unpause", PG)
    wait("database recovery", lambda: stored([during]) and queued() == 0, 60)
    docker("exec", MQ, "rabbitmqctl", "-q", "close_all_connections", "synthetic broker failure")
    reconnected = valid()
    publish([reconnected])
    wait("broker recovery", lambda: stored([reconnected]) and queued() == 0)
    require(quarantined() == start + len(cases) + 1, "A temporary failure was quarantined")
    print("Database and broker outages: events retried and stored, none quarantined", flush=True)

    for statement in (
        "SELECT content FROM hia.quarantined_messages",
        "UPDATE hia.quarantined_messages SET reason=reason",
        "DELETE FROM hia.quarantined_messages",
    ):
        result = subprocess.run(
            ["docker", "exec", PG, "psql", "-U", "hia_app", "-d", "hia", "-c", statement],
            capture_output=True,
            timeout=30,
        )
        require(b"permission denied" in result.stderr, "Application role has excess quarantine access")
    print("Application role cannot read content, update or delete", flush=True)


def cleanup():
    docker("unpause", PG, check=False)
    docker("rm", "-f", "-v", WORKER, COWRIE, CLIENT, check=False)
    for expression in (
        f'rabbit_amqqueue:delete_with(rabbit_misc:r(<<"hia">>, queue, <<"{QUEUE}">>), false, false, <<"phase75">>).',
        f'rabbit_exchange:delete(rabbit_misc:r(<<"hia">>, exchange, <<"{EXCHANGE}">>), false, <<"phase75">>).',
    ):
        docker("exec", MQ, "rabbitmqctl", "-q", "eval", expression, check=False)
    docker("exec", MQ, "rabbitmqctl", "-q", "delete_user", "hia-consumer", check=False)
    docker("network", "rm", f"{PROJECT}_cowrie_lab", check=False)


def main():
    setup()
    print("Isolated worker container ready", flush=True)

    # Records received before activation must not alert, even when normalized now.
    activated = datetime.fromisoformat(
        sql(
            "SELECT to_char(activated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"+00:00\"') FROM hia.analysis_configuration"
        )
    )
    old = [
        envelope(
            HISTORY,
            "cowrie",
            json.dumps(
                {
                    "eventid": "cowrie.login.failed",
                    "src_ip": "192.0.2.76",
                    "timestamp": (activated - timedelta(minutes=5, seconds=-n)).isoformat(),
                }
            ),
            activated - timedelta(minutes=4),
        )
        for n in range(5)
    ]
    publish(old)
    wait("pre-activation records", lambda: analyzed(old))
    require(alerts(HISTORY) == 0, "Pre-activation history produced an alert")
    require(
        sql(f"SELECT count(*) FROM hia.analysis_events WHERE source_id='{HISTORY}'") == "0",
        "History entered analysis state",
    )
    print("Pre-activation: 5 qualifying failures, 0 alerts", flush=True)

    first = [envelope(SOURCE, "cowrie", row) for row in real_failures(4)]
    publish(first)
    wait("four failures", lambda: analyzed(first))
    require(alerts() == 0, "Alert below threshold")
    print("Genuine Cowrie failures: 4 -> 0 alerts", flush=True)
    first += [envelope(SOURCE, "cowrie", row) for row in real_failures(1)]
    publish(first[4:])
    wait("fifth failure", lambda: analyzed(first))
    require(alerts() == 1, "Threshold did not produce one alert")
    print("5 -> 1 alert", flush=True)
    extra = [envelope(SOURCE, "cowrie", row) for row in real_failures(3)]
    publish(extra)
    wait("continued failures", lambda: analyzed(extra))
    require(alerts() == 1, "Continued failures flooded alerts")
    ended = time.monotonic()
    print("8 -> 1 alert", flush=True)

    row = json.loads(
        sql(f"""SELECT row_to_json(x) FROM (SELECT a.alert_id, host(source_ip) AS ip, scope, threshold, window_seconds,
      severity, honeypot_type, observed_from, observed_to, evidence_ids,
      (SELECT array_agg(e.raw_event_id ORDER BY position) FROM hia.detection_alert_evidence e WHERE e.alert_id=a.alert_id) AS links,
      (SELECT min(occurred_at) FROM hia.normalized_events WHERE raw_event_id=ANY(evidence_ids)) AS first,
      (SELECT max(occurred_at) FROM hia.normalized_events WHERE raw_event_id=ANY(evidence_ids)) AS last
      FROM hia.detection_alerts a WHERE source_id='{SOURCE}') x""")
    )
    ids = [m["eventId"] for m in first]
    require(row["evidence_ids"] == ids and row["links"] == ids, "Alert evidence is not the triggering publications")
    require(
        (row["observed_from"], row["observed_to"]) == (row["first"], row["last"]),
        "Observed range differs from evidence",
    )
    require(
        (row["scope"], row["threshold"], row["window_seconds"], row["severity"], row["honeypot_type"])
        == ("exclude-known-test", 5, 60, "medium", "cowrie"),
        "Alert settings differ",
    )
    require(row["ip"] == json.loads(first[0]["rawEvent"])["src_ip"], "Alert source IP differs from Cowrie")
    print(
        f"Alert {row['alert_id']}: {row['observed_from']} to {row['observed_to']}, 5 ordered evidence links verified",
        flush=True,
    )

    moment = datetime.fromisoformat(json.loads(first[0]["rawEvent"])["timestamp"].replace("Z", "+00:00"))
    canary = [
        envelope(
            CANARY,
            "opencanary",
            json.dumps(
                {
                    "logtype": 3000,
                    "src_host": row["ip"],
                    "logdata": {},
                    "utc_time": (moment + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S.%f"),
                }
            ),
        )
    ]
    publish(canary)
    wait("OpenCanary event", lambda: analyzed(canary))
    result = json.loads(
        node(
            """import pg from 'pg';
      import { IntelligenceRepository } from '/app/dist/modules/intelligence/repository.js';
      import { CorrelationRepository } from '/app/dist/modules/intelligence/correlation.js';
      const pool = new pg.Pool({ host: 'postgres', database: 'hia', user: 'hia_app', password: 'phase75-synthetic-app', max: 1 });
      const statistics = await new IntelligenceRepository(pool).statistics(input);
      const correlation = await new CorrelationRepository(pool).correlate({ filters: input, windowSeconds: 60 });
      console.log(JSON.stringify({ statistics, correlation })); await pool.end();""",
            {
                "scope": "exclude-known-test",
                "instanceIds": [SOURCE, CANARY],
                "from": (moment - timedelta(minutes=1)).isoformat(),
                "to": (moment + timedelta(minutes=5)).isoformat(),
            },
        )
    )
    stats = result["statistics"]
    counts = {(b["kind"], b["value"]): b["count"] for b in stats["breakdown"]}
    require(stats["total"] == "9" and stats["uniqueSourceIps"] == "1", "Statistics totals differ")
    require(
        counts.get(("instances", SOURCE)) == "8" and counts.get(("instances", CANARY)) == "1",
        "Instance statistics differ",
    )
    groups = result["correlation"]["correlations"]
    require(groups and groups[0]["evidence"], "No cross-honeypot correlation")
    evidence = {e["publicationId"] for g in groups for e in g["evidence"]}
    require(canary[0]["eventId"] in evidence and set(ids) <= evidence, "Correlation evidence differs")
    print(f"Statistics 8 Cowrie + 1 OpenCanary; correlation groups {len(groups)}, evidence matched", flush=True)

    docker("restart", WORKER)
    wait("restart readiness", ready)
    publish(first + extra)
    wait("replayed deliveries", lambda: queued() == 0)
    time.sleep(6)
    require(alerts() == 1, "Restart or redelivery duplicated an alert")
    print("Worker restarted, 8 redeliveries: still 1 alert, no duplicate events", flush=True)

    # These checks also use up the quiet gap that the second burst needs.
    verify_quarantine(first[0], canary[0]["rawEvent"])
    # A far-future source timestamp on another stream; the second burst must still alert there.
    future = json.loads(first[0]["rawEvent"]) | {
        "timestamp": (datetime.now(timezone.utc) + timedelta(days=3650)).isoformat()
    }
    wait("worker readiness", ready)
    time.sleep(max(0, 62 - (time.monotonic() - ended)))
    skewed = [envelope(SKEWED, "cowrie", json.dumps(future))]
    publish(skewed)
    second = [envelope(SOURCE, "cowrie", r) for r in real_failures(5)]
    # Hold the analysis lock so two rows are certainly pending when the worker is killed.
    holder = subprocess.Popen(
        ["docker", "exec", "-i", PG, "psql", "-qAt", "-U", "hia_admin", "-d", "hia"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    try:
        holder.stdin.write(b"SELECT pg_advisory_lock(hashtext('hia_automatic_analysis')); SELECT 'locked';\n")
        holder.stdin.flush()
        while holder.stdout.readline().strip() != b"locked":
            require(holder.poll() is None, "Analysis lock was not acquired")
        publish(second[:2])
        pending = (
            f"SELECT count(*) FROM hia.normalized_events WHERE analysis_pending AND raw_event_id IN ({in_ids(second)})"
        )
        wait("two pending rows", lambda: sql(pending) == "2")
        docker("kill", WORKER)
        publish(second[2:])
    finally:
        holder.stdin.close()
        holder.wait(20)
    require(sql(pending) == "2" and queued() == 3 and alerts() == 1, "Work was not retained while the worker was down")
    docker("start", WORKER)
    wait("backlog", lambda: analyzed(second))
    require(alerts() == 2, "Second burst did not produce exactly one new alert")
    latest = sql(
        f"SELECT array_to_string(evidence_ids, ',') FROM hia.detection_alerts WHERE source_id='{SOURCE}' ORDER BY observed_from DESC LIMIT 1"
    )
    require(latest == ",".join(m["eventId"] for m in second), "Second alert evidence differs")
    skewed += [envelope(SKEWED, "cowrie", m["rawEvent"]) for m in second]
    publish(skewed[1:])
    wait("failures after a future timestamp", lambda: analyzed(skewed))
    require(alerts(SKEWED) == 1, "A future timestamp silenced later failures")
    require(
        sql(
            f"SELECT occurred_at > now() + interval '9 years' FROM hia.normalized_events WHERE raw_event_id='{skewed[0]['eventId']}'"
        )
        == "t",
        "Original timestamp was not kept",
    )
    print("Timestamp 10 years ahead: original kept, later failures still produced 1 alert", flush=True)
    everything = first + extra + second + canary + old
    require(analyzed(everything), "An event was skipped")
    print("Killed with 2 pending + 3 queued: all analyzed after start, second burst -> 2 alerts total", flush=True)

    verify_break_in()
    logs = docker("logs", WORKER)
    require(
        not any(text in logs for text in ("synthetic-invalid", "tool.sh", row["ip"], "not json", first[0]["eventId"])),
        "Worker logs contain event content",
    )
    print("Isolated worker verification passed")


if __name__ == "__main__":
    code = 0
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        code = 1
    finally:
        cleanup()
    sys.exit(code)
