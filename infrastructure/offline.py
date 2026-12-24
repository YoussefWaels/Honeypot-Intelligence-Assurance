"""Run a short Python program in a container without network, privileges or writable storage, except for one directory.

The scripts that create the laboratory's secrets use it, so that new passwords and keys never pass through the computer's own programs.
"""

from pathlib import Path
import subprocess

IMAGE = "cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284"


def run_offline(source: str, output: Path, user: str = "999:999") -> None:
    """The program finds the directory `output` at /output. The files it creates there belong to `user`, whose service reads them."""
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--pull",
            "never",
            "--network",
            "none",
            "--user",
            user,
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
            # The image declares these as volumes; empty read-only mounts avoid leaving anonymous ones behind.
            "--tmpfs",
            "/cowrie/cowrie-git/etc:ro,size=1m",
            "--tmpfs",
            "/cowrie/cowrie-git/var:ro,size=1m",
            "--mount",
            f"type=bind,source={output},target=/output",
            "--entrypoint",
            "/cowrie/cowrie-env/bin/python3",
            IMAGE,
            "-",
        ],
        input=source.encode(),
        check=True,
    )
