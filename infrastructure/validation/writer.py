"""Append numbered synthetic honeypot events to both log files at a fixed rate. Runs in a container without a network."""

from datetime import datetime, timezone
import json
import os
import sys
import time

run, rate, seconds = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
files = [
    os.open(path, os.O_WRONLY | os.O_APPEND)
    for path in ("/cowrie-logs/cowrie.json", "/opencanary-logs/opencanary.json")
]
KINDS = ("cowrie.session.connect", "cowrie.login.failed", "cowrie.command.input", "cowrie.session.closed")
start, total = time.monotonic(), int(rate * seconds)
for n in range(total):
    time.sleep(max(0, start + n / rate - time.monotonic()))
    now, address = datetime.now(timezone.utc), f"198.18.{n % 7}.{n % 250 + 1}"
    mark = {"run": run, "n": n, "sentAt": now.isoformat()}
    if n % 2:
        event = {
            "dst_host": "192.0.2.20",
            "dst_port": 8080,
            "logdata": {"PATH": "/index.html", "USERAGENT": "synthetic"},
            "logtype": 3000,
            "node_id": "opencanary-lab",
            "src_host": address,
            "src_port": 40000,
            "utc_time": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
            **mark,
        }
    else:
        kind = KINDS[n // 2 % 4]
        event = {
            "eventid": kind,
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "src_ip": address,
            "src_port": 40000,
            "protocol": "ssh",
            "session": f"v{n // 8}",
            "message": f"synthetic {kind}",
            **({"username": "root", "password": "synthetic-value"} if kind == "cowrie.login.failed" else {}),
            **mark,
        }
    # One write per line, so a line is never mixed with one of the honeypot's own.
    os.write(files[n % 2], (json.dumps(event) + "\n").encode())
print(json.dumps({"sent": total, "seconds": round(time.monotonic() - start, 1)}))
