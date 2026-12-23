"""Import only the prepared consumer identity into the running broker."""

import json
import subprocess
from generate_secrets import DIRECTORY

x = json.loads((DIRECTORY / "definitions.json").read_text())
users = [u for u in x["users"] if u["name"] == "hia-consumer"]
permissions = [p for p in x["permissions"] if p["user"] == "hia-consumer" and p["vhost"] == "hia"]
if len(users) != 1 or len(permissions) != 1:
    raise SystemExit("Consumer identity is missing or ambiguous")
payload = json.dumps({"users": users, "permissions": permissions}).encode()
subprocess.run(
    [
        "docker",
        "compose",
        "-f",
        "infrastructure/compose.yaml",
        "exec",
        "-T",
        "rabbitmq",
        "sh",
        "-c",
        'umask 077; f=$(mktemp /tmp/hia-consumer.XXXXXX) || exit 1; trap "rm -f $f" EXIT; cat > "$f" && rabbitmqctl import_definitions "$f"',
    ],
    input=payload,
    check=True,
)
