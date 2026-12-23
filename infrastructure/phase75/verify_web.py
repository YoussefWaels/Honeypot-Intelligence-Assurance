"""Browser test of the web interface on an isolated in-memory database.

Uses synthetic data and a temporary user with a random password. It never contacts the live services.
With --look=busy, --look=little or --look=none it photographs every page with that much data instead.
With --performance it adds 10,000 synthetic events and measures the API instead.
Build first: docker compose -f infrastructure/compose.yaml --profile web build web-api
To test code that the live services must not use yet, build images with other names and set HIA_TEST_WEB_IMAGE and HIA_TEST_BACKEND_IMAGE.
"""

import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infrastructure/phase75/compose.yaml")]
NAME, LAB, IMAGE, PORT = (
    "hia-web-browser-test",
    "hia-web-browser-lab",
    os.environ.get("HIA_TEST_WEB_IMAGE", "hia-web:phase-10"),
    3197,
)
URL = f"http://127.0.0.1:{PORT}"
SECRETS = (
    "mkdir -p /run/postgres; "
    "printf phase75-synthetic-admin > /run/postgres/password; printf phase75-synthetic-app > /run/postgres/app-password; "
    "printf phase75-synthetic-web > /run/postgres/web-password; chmod 644 /run/postgres/*; "
)


def run(*command, check=True, quiet=True, env=None, cwd=ROOT):
    result = subprocess.run(
        command,
        cwd=cwd,
        env={**os.environ, **(env or {})},
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=quiet,
    )
    if check and result.returncode:
        raise SystemExit(
            f"Failed: {' '.join(command[:4])}\n{(result.stdout or '')[-1500:]}{(result.stderr or '')[-1500:]}"
        )
    return (result.stdout or "").strip()


def clean():
    run("docker", "rm", "-f", NAME, LAB, check=False)
    run(*COMPOSE, "down", check=False)
    run("docker", "network", "rm", NAME, check=False)


def main():
    user, password = "browser-test", secrets.token_urlsafe(18)
    # Values are passed by name only, so they do not appear in a process list.
    measure, look = (
        "--performance" in sys.argv,
        next((value[7:] for value in sys.argv if value.startswith("--look=")), ""),
    )
    if look not in ("", "busy", "little", "none"):
        raise SystemExit("--look needs busy, little or none")
    login = {
        "TEST_USER": user,
        "TEST_PASSWORD": password,
        "SEED_EVENTS": "10000" if measure else "0",
        "SEED_DATA": look,
    }
    clean()
    try:
        run(*COMPOSE, "up", "-d", "--wait", "postgres")
        run(*COMPOSE, "run", "--rm", "--no-deps", "migrate")
        expected = run(
            "docker",
            "run",
            "--rm",
            "--network",
            "hia-phase75-isolated_lab",
            "--user",
            "0:0",
            "--memory",
            "192m",
            "-e",
            "TEST_USER",
            "-e",
            "TEST_PASSWORD",
            "-e",
            "SEED_EVENTS",
            "-e",
            "SEED_DATA",
            "-v",
            f"{ROOT / 'frontend/e2e/seed.mjs'}:/seed.mjs:ro",
            "--entrypoint",
            "sh",
            IMAGE,
            "-c",
            SECRETS + "exec node /seed.mjs",
            env=login,
        ).splitlines()[-1]
        run("docker", "network", "create", NAME)
        # The same limits as the live service.
        run(
            "docker",
            "create",
            "--name",
            NAME,
            "--network",
            NAME,
            "-p",
            f"127.0.0.1:{PORT}:{PORT}",
            "--user",
            "0:0",
            "--memory",
            "128m",
            "--memory-swap",
            "128m",
            "--cpus",
            "0.5",
            "-e",
            "HOST=0.0.0.0",
            "-e",
            f"PORT={PORT}",
            "-e",
            f"WEB_ORIGINS={URL}",
            "-e",
            "DATABASE_HOST=postgres",
            "-e",
            "DATABASE_NAME=hia",
            "-e",
            "DATABASE_USER=hia_web",
            "-e",
            "DATABASE_PASSWORD_FILE=/run/postgres/web-password",
            "--entrypoint",
            "sh",
            IMAGE,
            "-c",
            SECRETS + "exec node --max-old-space-size=64 dist/web.js",
        )
        run("docker", "network", "connect", "hia-phase75-isolated_lab", NAME)
        run("docker", "start", NAME)
        if not measure and not look:
            # Stands in for the honeypots, the worker and the assessment runner while a page is open.
            run(
                "docker",
                "run",
                "-d",
                "--name",
                LAB,
                "--network",
                "hia-phase75-isolated_lab",
                "--user",
                "0:0",
                "--memory",
                "128m",
                "-v",
                f"{ROOT / 'frontend/e2e/lab.mjs'}:/lab.mjs:ro",
                "--entrypoint",
                "sh",
                IMAGE,
                "-c",
                SECRETS + "exec sleep 900",
            )
        for attempt in range(30):
            try:
                urllib.request.urlopen(f"{URL}/ready", timeout=2).close()
                break
            except OSError:
                time.sleep(1)
        else:
            raise SystemExit("The isolated web API did not start")
        npx = shutil.which("npx") or "npx"
        command = (
            ["node", "e2e/performance.mjs"]
            if measure
            else [npx, "playwright", "test", *(["screens.spec.ts"] if look else sys.argv[1:])]
        )
        result = subprocess.run(
            command,
            cwd=ROOT / "frontend",
            env={
                **os.environ,
                "HIA_TEST_URL": URL,
                "HIA_TEST_USER": user,
                "HIA_TEST_PASSWORD": password,
                "HIA_TEST_EXPECTED": expected,
                "HIA_TEST_LAB": LAB,
                "HIA_TEST_LOOK": look,
                "HIA_TEST_CONTAINER": NAME,
            },
        )
        logs = [
            line
            for line in run("docker", "logs", NAME, check=False).splitlines()
            if '"level":50' in line or not line.startswith("{")
        ]
        if logs:
            print("Server errors:", *logs[-10:], sep="\n")
        peak = run("docker", "exec", NAME, "cat", "/sys/fs/cgroup/memory.peak", check=False)
        print(
            f"Web API memory peak: {int(peak or 0) / 1048576:.0f} MiB of 128 MiB; out of memory: {run('docker', 'inspect', NAME, '--format', '{{.State.OOMKilled}}')}"
        )
        return result.returncode
    finally:
        clean()


if __name__ == "__main__":
    sys.exit(main())
