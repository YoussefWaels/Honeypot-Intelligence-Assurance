"""Attack the login page of the laboratory's OpenCanary, so that the rules for websites raise alerts. Part of the demo.

  python infrastructure/demo/web_attack.py

It opens the page with the name of a scanning tool and sends logins that OpenCanary never accepts, one of them with text that tries to
change a database query. There is no database behind that page. The events and alerts count as operational, and
stay until the demo or clean_up.py deletes them. A short-lived container on OpenCanary's isolated network sends them. The target is fixed. See docs/demo.md.
"""

import json
import subprocess

import break_in

TOOL = "sqlmap/1.8 (demo)"
LOGINS = [
    ["admin", "admin"],
    ["manager", "synthetic-one"],
    ["office", "synthetic-two"],
    ["webmaster", "synthetic-three"],
    ["support", "synthetic-four"],
    ["admin' OR '1'='1", "synthetic-five"],
]
ALERTS = {
    "web_scanner": "Web scanning tool",
    "default_credentials": "Default credentials tried",
    "repeated_web_logins": "Repeated web logins",
    "injection_attempt": "Injection attempt",
}


def attack(project):
    """Whether the attack was carried out completely."""
    break_in.wait_for_label(project, "opencanary-lab")
    result = subprocess.run(
        break_in.command(f"{project}_opencanary_lab", "web_attack_client.py"),
        input=json.dumps({"tool": TOOL, "logins": LOGINS}),
        text=True,
        stderr=subprocess.PIPE,
    )
    return result.returncode == 0


if __name__ == "__main__":
    break_in.main(attack, __doc__)
