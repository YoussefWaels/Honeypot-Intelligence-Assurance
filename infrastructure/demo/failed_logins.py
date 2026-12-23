"""Send failed SSH logins to the laboratory's Cowrie, so that the detection rule raises an alert.

  python infrastructure/demo/failed_logins.py [--count 6]

The events and the alert are stored for good and count as operational. A short-lived container on Cowrie's isolated network sends
them, with invented user names and a password that is never accepted. The target is fixed. See docs/demo.md.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

CLIENT = "cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284"
SCRIPT = Path(__file__).resolve().parents[1] / "assurance" / "interaction.py"
NAMES = ["admin", "root", "oracle", "test", "backup", "postgres"]
# One client for all logins, because the rule counts them for each source address.
LOOP = ("import json,subprocess,sys\nfor name in json.load(sys.stdin):\n"
        " r=subprocess.run([sys.executable,'/interaction.py'],input=json.dumps({'service':'ssh','host':'cowrie','port':2222,'marker':name}),capture_output=True,text=True)\n"
        " if r.returncode: sys.exit('Cowrie did not answer. Is the laboratory running?')\n"
        " print(f\"{name}: {'refused, as expected' if json.loads(r.stdout)['expected'] else 'unexpected answer'}\",flush=True)\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--count", type=int, default=6, choices=range(1, 21), metavar="1-20")
    parser.add_argument("--project", default="hia-cowrie-lab", choices=["hia-cowrie-lab", "hia-setup-test"], help="Compose project of the laboratory")
    options = parser.parse_args()
    return subprocess.run(["docker", "run", "--rm", "-i", "--pull", "never", "--network", f"{options.project}_cowrie_lab", "--user", "999:999", "--read-only", "--cap-drop", "ALL",
                           "--security-opt", "no-new-privileges:true", "--memory", "128m", "--cpus", "0.5", "--mount", f"type=bind,source={SCRIPT},target=/interaction.py,readonly",
                           "--tmpfs", "/cowrie/cowrie-git/etc:ro,size=1m", "--tmpfs", "/cowrie/cowrie-git/var:ro,size=1m", "--entrypoint", "/cowrie/cowrie-env/bin/python3", CLIENT, "-c", LOOP],
                          input=json.dumps([NAMES[n % len(NAMES)] for n in range(options.count)]), text=True).returncode


if __name__ == "__main__":
    sys.exit(main())
