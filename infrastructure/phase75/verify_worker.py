"""Exercise the real worker process with genuine Cowrie failures in the isolated Phase 7.5 project.

Requires the isolated postgres and rabbitmq services, already migrated. Adds uniquely named
synthetic records there and never contacts the operational project. The second burst needs a
real 60-second quiet gap, so a run takes roughly three minutes. Payloads are never printed.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
PROJECT = "hia-phase75-isolated"
COMPOSE = ["compose", "-f", str(HERE / "compose.yaml"), "--project-name", PROJECT, "--profile", "worker"]
PG, MQ, WORKER, COWRIE = (f"{PROJECT}-{name}-1" for name in ("postgres", "rabbitmq", "worker", "cowrie"))
CLIENT = f"{PROJECT}-client"
PYTHON = "/cowrie/cowrie-env/bin/python3"
LOG = "/cowrie/cowrie-git/var/log/cowrie/cowrie.json"
RUN = uuid.uuid4().hex[:12]
SOURCE, CANARY, HISTORY = (f"phase75-{name}-{RUN}" for name in ("worker-cowrie", "worker-canary", "history"))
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
    return docker("exec", "-i", PG, "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "hia_admin", "-d", "hia",
                  data=query.encode()).strip()


def node(source, value):
    return docker("exec", "-i", CLIENT, "node", "--input-type=module", "-e",
                  "import { readFileSync } from 'node:fs'; const input = JSON.parse(readFileSync(0, 'utf8'));" + source,
                  data=json.dumps(value).encode())


def wait(label, test, seconds=40):
    deadline = time.monotonic() + seconds
    while not test():
        require(time.monotonic() < deadline, f"Timed out: {label}")
        time.sleep(0.5)


def publish(messages):
    node("""import { connect } from 'amqplib';
      const c = await connect('amqp://phase75-test:phase75-synthetic-broker@rabbitmq:5672/hia');
      const ch = await c.createConfirmChannel();
      await ch.assertExchange('hia.raw.exchange', 'direct', { durable: true });
      await ch.assertQueue('hia.raw.events', { durable: true });
      await ch.bindQueue('hia.raw.events', 'hia.raw.exchange', 'raw');
      for (const m of input) ch.publish('hia.raw.exchange', 'raw', Buffer.from(JSON.stringify(m)), { persistent: true, messageId: m.eventId });
      await ch.waitForConfirms(); await c.close();""", messages)


def envelope(source, kind, raw, received=None):
    received = received or datetime.now(timezone.utc)
    return {"version": 1, "eventId": str(uuid.uuid4()), "sourceId": source, "sourceType": kind,
            "receivedAt": received.isoformat(timespec="milliseconds").replace("+00:00", "Z"), "rawEvent": raw}


def in_ids(messages):
    return ",".join(f"'{m['eventId']}'" for m in messages)


def analyzed(messages):
    return int(sql(f"SELECT count(*) FROM hia.normalized_events WHERE analysis_pending=false AND raw_event_id IN ({in_ids(messages)})")) == len(messages)


def alerts(source=SOURCE):
    return int(sql(f"SELECT count(*) FROM hia.detection_alerts WHERE source_id='{source}'"))


def status():
    out = docker("exec", WORKER, "node", "-e",
                 "Promise.all(['ready','analysis'].map(p=>fetch('http://127.0.0.1:3001/'+p).then(async r=>[r.status,await r.json()]))).then(v=>console.log(JSON.stringify(v)))",
                 check=False)
    return json.loads(out) if out.strip() else None


def ready():
    value = status()
    return bool(value) and value[0][0] == 200 and value[1][1]["analysis"] == "ready"


def queued():
    rows = [r.split("\t") for r in docker("exec", MQ, "rabbitmqctl", "-q", "list_queues", "-p", "hia", "name", "messages").splitlines()]
    return next((int(r[1]) for r in rows if r[0] == QUEUE), 0)


def cowrie_python(source):
    # The Cowrie image has no shell or coreutils.
    return docker("exec", COWRIE, PYTHON, "-c", source)


def real_failures(count):
    """Return exact Cowrie JSON log lines for `count` new genuine login failures."""
    read = lambda: [r for r in cowrie_python(f"import os; print(open({LOG!r}).read() if os.path.exists({LOG!r}) else '')").splitlines() if '"cowrie.login.failed"' in r]
    before = len(read())
    details = json.loads(docker("inspect", COWRIE))[0]
    network = f"{PROJECT}_cowrie_lab"
    keys = cowrie_python("import glob; [print(open(p).read().split()[1]) for p in glob.glob('/cowrie/cowrie-git/var/lib/cowrie/ssh_host_*_key.pub')]").split()
    settings = {"address": details["NetworkSettings"]["Networks"][network]["IPAddress"], "username": "synthetic",
                "password": "synthetic", "host_keys": keys, "count": count}
    docker("run", "--rm", "-i", "--pull", "never", "--network", network, "--dns", "127.0.0.1", "--user", "999:999",
           "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "128m",
           "--cpus", "0.5", "--pids-limit", "64",
           "--mount", f"type=bind,source={HERE / 'ssh_failures.py'},target=/lab/ssh_failures.py,readonly",
           "--mount", f"type=bind,source={HERE.parent / 'cowrie' / 'ssh_lab_client.py'},target=/lab/ssh_lab_client.py,readonly",
           "--entrypoint", PYTHON, details["Config"]["Image"], "/lab/ssh_failures.py", data=json.dumps(settings).encode())
    wait("Cowrie log lines", lambda: len(read()) >= before + count, 10)
    rows = read()[before:]
    require(len(rows) == count, "Unexpected number of Cowrie failures")
    return rows


def setup():
    require(sql("SELECT max(version) FROM hia.schema_migrations") == "5", "Isolated database is not migrated")
    users = docker("exec", MQ, "rabbitmqctl", "-q", "list_users")
    if "hia-consumer" not in users:
        docker("exec", MQ, "rabbitmqctl", "-q", "add_user", "hia-consumer", "phase75-synthetic-consumer")
    docker("exec", MQ, "rabbitmqctl", "-q", "set_permissions", "-p", "hia", "hia-consumer", "^$", "^$", r"^hia\.raw\.events$")
    docker(*COMPOSE, "run", "-d", "--no-deps", "--name", CLIENT, "--entrypoint", "sleep", "verify", "900")
    publish([])
    require(queued() == 0, "Isolated application queue is not empty")
    docker(*COMPOSE, "up", "-d", "--no-deps", "--pull", "never", "worker", "cowrie")
    wait("worker readiness", ready)
    wait("Cowrie listener", lambda: "ready" in docker(
        "exec", COWRIE, PYTHON, "-c",
        "print('ready' if any(':08AE ' in l and ' 0A ' in l for l in open('/proc/net/tcp')) else '')", check=False))


def cleanup():
    docker("rm", "-f", "-v", WORKER, COWRIE, CLIENT, check=False)
    for expression in (f'rabbit_amqqueue:delete_with(rabbit_misc:r(<<"hia">>, queue, <<"{QUEUE}">>), false, false, <<"phase75">>).',
                       f'rabbit_exchange:delete(rabbit_misc:r(<<"hia">>, exchange, <<"{EXCHANGE}">>), false, <<"phase75">>).'):
        docker("exec", MQ, "rabbitmqctl", "-q", "eval", expression, check=False)
    docker("exec", MQ, "rabbitmqctl", "-q", "delete_user", "hia-consumer", check=False)
    docker("network", "rm", f"{PROJECT}_cowrie_lab", check=False)


def main():
    setup()
    print("Isolated worker container ready", flush=True)

    # Records received before activation must not alert, even when normalized now.
    activated = datetime.fromisoformat(sql(
        "SELECT to_char(activated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"+00:00\"') FROM hia.analysis_configuration"))
    old = [envelope(HISTORY, "cowrie", json.dumps({"eventid": "cowrie.login.failed", "src_ip": "192.0.2.76",
           "timestamp": (activated - timedelta(minutes=5, seconds=-n)).isoformat()}), activated - timedelta(minutes=4)) for n in range(5)]
    publish(old)
    wait("pre-activation records", lambda: analyzed(old))
    require(alerts(HISTORY) == 0, "Pre-activation history produced an alert")
    require(sql(f"SELECT count(*) FROM hia.analysis_events WHERE source_id='{HISTORY}'") == "0", "History entered analysis state")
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

    row = json.loads(sql(f"""SELECT row_to_json(x) FROM (SELECT a.alert_id, host(source_ip) AS ip, scope, threshold, window_seconds,
      severity, honeypot_type, observed_from, observed_to, evidence_ids,
      (SELECT array_agg(e.raw_event_id ORDER BY position) FROM hia.detection_alert_evidence e WHERE e.alert_id=a.alert_id) AS links,
      (SELECT min(occurred_at) FROM hia.normalized_events WHERE raw_event_id=ANY(evidence_ids)) AS first,
      (SELECT max(occurred_at) FROM hia.normalized_events WHERE raw_event_id=ANY(evidence_ids)) AS last
      FROM hia.detection_alerts a WHERE source_id='{SOURCE}') x"""))
    ids = [m["eventId"] for m in first]
    require(row["evidence_ids"] == ids and row["links"] == ids, "Alert evidence is not the triggering publications")
    require((row["observed_from"], row["observed_to"]) == (row["first"], row["last"]), "Observed range differs from evidence")
    require((row["scope"], row["threshold"], row["window_seconds"], row["severity"], row["honeypot_type"])
            == ("exclude-known-test", 5, 60, "medium", "cowrie"), "Alert settings differ")
    require(row["ip"] == json.loads(first[0]["rawEvent"])["src_ip"], "Alert source IP differs from Cowrie")
    print(f"Alert {row['alert_id']}: {row['observed_from']} to {row['observed_to']}, 5 ordered evidence links verified", flush=True)

    moment = datetime.fromisoformat(json.loads(first[0]["rawEvent"])["timestamp"].replace("Z", "+00:00"))
    canary = [envelope(CANARY, "opencanary", json.dumps({"logtype": 3000, "src_host": row["ip"], "logdata": {},
              "utc_time": (moment + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S.%f")}))]
    publish(canary)
    wait("OpenCanary event", lambda: analyzed(canary))
    result = json.loads(node("""import pg from 'pg';
      import { IntelligenceRepository } from '/app/dist/modules/intelligence/repository.js';
      import { CorrelationRepository } from '/app/dist/modules/intelligence/correlation.js';
      const pool = new pg.Pool({ host: 'postgres', database: 'hia', user: 'hia_app', password: 'phase75-synthetic-app', max: 1 });
      const statistics = await new IntelligenceRepository(pool).statistics(input);
      const correlation = await new CorrelationRepository(pool).correlate({ filters: input, windowSeconds: 60 });
      console.log(JSON.stringify({ statistics, correlation })); await pool.end();""",
        {"scope": "exclude-known-test", "instanceIds": [SOURCE, CANARY],
         "from": (moment - timedelta(minutes=1)).isoformat(), "to": (moment + timedelta(minutes=5)).isoformat()}))
    stats = result["statistics"]
    counts = {(b["kind"], b["value"]): b["count"] for b in stats["breakdown"]}
    require(stats["total"] == "9" and stats["uniqueSourceIps"] == "1", "Statistics totals differ")
    require(counts.get(("instances", SOURCE)) == "8" and counts.get(("instances", CANARY)) == "1", "Instance statistics differ")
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
    for label, bad in (("invalid envelope", {**envelope(SOURCE, "cowrie", "{}"), "version": 2}),
                       ("conflicting UUID", {**first[0], "rawEvent": "{}"})):
        later = [envelope(CANARY, "opencanary", canary[0]["rawEvent"])]
        wait("worker readiness", ready)
        publish([bad] + later)
        wait("paused worker", lambda: (status() or [[0, {}]])[0][1].get("worker") == "paused")
        time.sleep(3)
        blocked = lambda: sql(f"SELECT count(*) FROM hia.raw_events WHERE publication_id IN ({in_ids(later)})") == "0"
        state = status()
        require(state[0][0] == 503 and blocked() and queued() == 2, "Expected the later event to be blocked")
        docker("restart", WORKER)
        wait("paused again", lambda: (status() or [[0, {}]])[0][1].get("worker") == "paused")
        require(blocked() and queued() == 2, "Restart unexpectedly cleared the blockage")
        docker("stop", WORKER)
        docker("exec", MQ, "rabbitmqctl", "-q", "purge_queue", "-p", "hia", QUEUE)
        docker("start", WORKER)
        print(f"{label}: worker paused (503), analysis {state[1][1]['analysis']}, later valid event blocked, also after restart", flush=True)
    wait("worker readiness", ready)
    time.sleep(max(0, 62 - (time.monotonic() - ended)))
    second = [envelope(SOURCE, "cowrie", r) for r in real_failures(5)]
    # Hold the analysis lock so two rows are certainly pending when the worker is killed.
    holder = subprocess.Popen(["docker", "exec", "-i", PG, "psql", "-qAt", "-U", "hia_admin", "-d", "hia"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        holder.stdin.write(b"SELECT pg_advisory_lock(hashtext('hia_automatic_analysis')); SELECT 'locked';\n")
        holder.stdin.flush()
        while holder.stdout.readline().strip() != b"locked":
            require(holder.poll() is None, "Analysis lock was not acquired")
        publish(second[:2])
        pending = f"SELECT count(*) FROM hia.normalized_events WHERE analysis_pending AND raw_event_id IN ({in_ids(second)})"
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
    latest = sql(f"SELECT array_to_string(evidence_ids, ',') FROM hia.detection_alerts WHERE source_id='{SOURCE}' ORDER BY observed_from DESC LIMIT 1")
    require(latest == ",".join(m["eventId"] for m in second), "Second alert evidence differs")
    everything = first + extra + second + canary + old
    require(analyzed(everything), "An event was skipped")
    print("Killed with 2 pending + 3 queued: all analyzed after start, second burst -> 2 alerts total", flush=True)

    logs = docker("logs", WORKER)
    require("synthetic-invalid" not in logs and row["ip"] not in logs, "Worker logs contain event content")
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
