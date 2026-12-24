"""Back up the laboratory, and restore a backup into a clean deployment.

  python infrastructure/backup/backup.py create [--output DIRECTORY]   while the laboratory runs; pauses only the collectors
  python infrastructure/backup/backup.py check BACKUP                  compare the files of a backup with its checksums
  python infrastructure/backup/backup.py test BACKUP                   restore into a disposable copy, check it and remove it
  python infrastructure/backup/backup.py restore BACKUP                restore into this repository, only if it has no secrets or volumes yet

A backup holds passwords, private keys and captured data, unencrypted. Keep it private and never commit it. See docs/backup.md.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infrastructure" / "honeypots"))
import manage  # noqa: E402

TEST, TEST_PORT = "hia-restore-test", 3196
POSTGRES = "postgres:17.12-alpine3.24@sha256:b1a82bbd00d3a590fa07ae000cf6043af30b41589fe4d1bfc758239d5ea610d7"
PYTHON = "cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284"
SERVICES = ["postgres", "rabbitmq", "backend-ingestion", "raw-event-worker", "web-api"]
# RabbitMQ is not included: a backup is taken only when its queue is empty, and its users come from the secrets.
VOLUMES = [
    "cowrie_etc",
    "cowrie_state",
    "cowrie_logs",
    "opencanary_logs",
    "fluent_bit_ingest_state",
    "fluent_bit_opencanary_ingest_state",
]
SECRETS = ["postgres/secrets", "rabbitmq/secrets", "ingestion/secrets"]
# The definitions of the honeypots that were added on the website.
ADDED = "honeypots/instances"
HELPER = ["docker", "run", "--rm", "-i", "--network", "none", "--user", "0:0", "--memory", "128m"]

# Fluent Bit finds its reading position by the inode of the log, which is a new one after a restore. Without this it would read
# everything again. A line that was only half written when the log was copied is cut, or the next event would be appended to it.
POSITIONS = """
import glob, os, sqlite3
db = sqlite3.connect('/state/tail.db')
for number, name, offset in db.execute('SELECT id, name, offset FROM in_tail_files').fetchall():
    if not os.path.exists(name):
        continue
    with open(name, 'r+b') as log:
        end = log.read().rfind(b'\\n') + 1
        if end >= offset:
            log.truncate(end)
    db.execute('UPDATE in_tail_files SET inode = ? WHERE id = ?', (os.stat(name).st_ino, number))
db.commit()
db.close()
for path in glob.glob('/state/tail.db*'):
    os.chown(path, 65532, 65532)
"""


def run(*command, data=None, output=None, timeout=300):
    """Return the output as text, or write it to the open file `output`. `data` is text or an open file."""
    source = {"stdin": data} if hasattr(data, "fileno") else {"input": (data or "").encode()}
    result = subprocess.run(
        command, stdout=output or subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **source
    )
    if result.returncode:
        raise SystemExit(f"Failed: {' '.join(command[:8])}\n{result.stderr.decode(errors='replace')[-1500:]}")
    return "" if output else result.stdout.decode(errors="replace").strip()


def volumes_of(instance_id):
    """The volumes of an added honeypot. Only one that pretends to be an SSH server has more than its log and its collector's positions."""
    return [
        f"{instance_id}_{part}"
        for part in (["etc", "state"] if instance_id.startswith("ssh-server-") else []) + ["logs", "collector"]
    ]


def psql(project, query, database="hia"):
    return run(
        "docker",
        "exec",
        "-i",
        f"{project}-postgres-1",
        "psql",
        "-U",
        "hia_admin",
        "-d",
        database,
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        data=query,
    )


def fingerprint(project):
    """Row count and content hash of every table. Sessions are not backed up, so everyone signs in again after a restore."""
    tables = psql(
        project, "SELECT tablename FROM pg_tables WHERE schemaname = 'hia' AND tablename <> 'web_sessions' ORDER BY 1"
    ).split()
    rows = psql(
        project,
        " UNION ALL ".join(
            f"SELECT '{t}', count(*), md5(coalesce(string_agg(md5(t::text), '' ORDER BY md5(t::text)), '')) FROM hia.{t} t"
            for t in tables
        )
        + " ORDER BY 1",
    )
    return {name: [int(count), digest] for name, count, digest in (line.split("|") for line in rows.splitlines())}


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def running(project):
    return set(
        run(
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--format",
            '{{.Label "com.docker.compose.service"}}',
        ).split()
    )


def wait(condition, seconds, problem):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise SystemExit(problem)
        time.sleep(2)


def create(output, lab):
    project = lab.project
    active = running(project)
    if missing := {"postgres", "rabbitmq", "raw-event-worker"} - active:
        raise SystemExit(f"Start the laboratory first. Not running: {', '.join(sorted(missing))}")
    output = output.resolve()
    if output.is_relative_to(ROOT):
        raise SystemExit("Choose a directory outside the repository, because a backup contains secrets")
    target = output / f"hia-{datetime.now():%Y%m%d-%H%M%S}"
    partial = target.with_name(target.name + ".partial")
    partial.mkdir(parents=True, mode=0o700)
    added = lab.added()
    volumes = [*VOLUMES, *(volume for instance_id in added for volume in volumes_of(instance_id))]
    paused = [manage.name_of(lab, collector) for _, collector in lab.everything().values() if collector in active]
    started = time.monotonic()
    try:
        # While no collector runs, the logs, the reading positions and the database belong together. The honeypots keep logging.
        if paused:
            run("docker", "stop", *paused)
        empty = lambda: all(
            line.split()[-1] == "0"
            for line in run(
                "docker",
                "exec",
                f"{project}-rabbitmq-1",
                "rabbitmqctl",
                "-q",
                "--no-table-headers",
                "list_queues",
                "-p",
                "hia",
                "messages",
            ).splitlines()
        )
        wait(empty, 60, "The queue did not become empty, so a backup would miss events. Check the worker.")
        for _ in range(3):
            tables = fingerprint(project)
            with (partial / "database.dump").open("wb") as file:
                run(
                    "docker",
                    "exec",
                    f"{project}-postgres-1",
                    "pg_dump",
                    "-U",
                    "hia_admin",
                    "-d",
                    "hia",
                    "--create",
                    "--format=custom",
                    "--exclude-table-data=hia.web_sessions",
                    output=file,
                )
            if fingerprint(project) == tables:
                break
        else:
            raise SystemExit("The database kept changing. Try again when no assessment is running.")
        with (partial / "roles.sql").open("wb") as file:
            run("docker", "exec", f"{project}-postgres-1", "pg_dumpall", "-U", "hia_admin", "--roles-only", output=file)
        for volume in volumes:
            with (partial / f"{volume}.tar").open("wb") as file:
                run(
                    *HELPER,
                    "-v",
                    f"{project}_{volume}:/data:ro",
                    "--entrypoint",
                    "tar",
                    POSTGRES,
                    "-C",
                    "/data",
                    "-cf",
                    "-",
                    ".",
                    output=file,
                )
    finally:
        if paused:
            run("docker", "start", *paused)
    pause = time.monotonic() - started
    with (partial / "secrets.tar").open("wb") as file:
        run(
            *HELPER,
            "-v",
            f"{lab.infrastructure}:/data:ro",
            "--entrypoint",
            "tar",
            POSTGRES,
            "-C",
            "/data",
            "-cf",
            "-",
            *SECRETS,
            *([ADDED] if added else []),
            output=file,
        )
    manifest = {
        "version": 1,
        "createdAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": run("git", "-C", str(ROOT), "rev-parse", "HEAD"),
        "tables": tables,
        "honeypots": added,
        "files": {path.name: sha256(path) for path in sorted(partial.iterdir())},
    }
    (partial / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    partial.rename(target)
    size = sum(path.stat().st_size for path in target.iterdir())
    print(
        f"Backup: {target}\n{tables['raw_events'][0]} raw events, {size / 1048576:.1f} MiB. The collectors were paused for {pause:.0f} seconds.\nIt contains secrets. Copy it to another disk and keep it private."
    )


def saved_volumes(manifest):
    # Backups from before honeypots could be added do not list any.
    return [*VOLUMES, *(volume for instance_id in manifest.get("honeypots", []) for volume in volumes_of(instance_id))]


def check(backup):
    path = backup / "manifest.json"
    if not path.is_file():
        raise SystemExit("This is not a finished backup")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    needed = {"database.dump", "roles.sql", "secrets.tar", *(f"{volume}.tar" for volume in saved_volumes(manifest))}
    if manifest.get("version") != 1 or set(manifest["files"]) != needed:
        raise SystemExit("The manifest does not describe a complete backup")
    for name, digest in manifest["files"].items():
        if not (backup / name).is_file() or sha256(backup / name) != digest:
            raise SystemExit(f"Damaged or missing: {name}")
    return manifest


def restore(backup, lab):
    manifest, infrastructure, project = check(backup), lab.infrastructure, lab.project
    if found := [
        name
        for name in [*SECRETS, ADDED]
        if (infrastructure / name).is_dir() and any((infrastructure / name).iterdir())
    ]:
        raise SystemExit(f"Nothing was changed. Secrets or honeypots exist already: {', '.join(found)}")
    if found := run("docker", "volume", "ls", "-q", "--filter", f"name=^{project}_"):
        raise SystemExit(f"Nothing was changed. Volumes of this project exist already:\n{found}")
    with (backup / "secrets.tar").open("rb") as file:
        run(
            *HELPER,
            "-v",
            f"{infrastructure}:/data",
            "--entrypoint",
            "tar",
            POSTGRES,
            "-C",
            "/data",
            "-xf",
            "-",
            data=file,
        )
    if lab.added() != sorted(manifest.get("honeypots", [])):
        raise SystemExit("The backup does not contain the definition of every honeypot it lists")
    honeypots = lab.everything()
    lab.compose(
        "up",
        "--no-start",
        "--no-deps",
        "--no-build",
        *SERVICES,
        *(service for pair in honeypots.values() for service in pair),
    )
    for volume in saved_volumes(manifest):
        with (backup / f"{volume}.tar").open("rb") as file:
            run(
                *HELPER,
                "-v",
                f"{project}_{volume}:/data",
                "--entrypoint",
                "sh",
                POSTGRES,
                "-c",
                "find /data -mindepth 1 -delete && tar -C /data -xf -",
                data=file,
            )
    for _, collector in honeypots.values():
        mounts = {
            mount["Destination"]: mount["Name"]
            for mount in json.loads(
                run("docker", "inspect", f"{project}-{collector}-1", "--format", "{{json .Mounts}}")
            )
            if mount["Type"] == "volume"
        }
        path = next(path for path in mounts if path.endswith("-logs"))
        run(
            *HELPER,
            "-v",
            f"{mounts[path]}:{path}",
            "-v",
            f"{mounts['/home/nonroot']}:/state",
            "--entrypoint",
            "/cowrie/cowrie-env/bin/python3",
            PYTHON,
            "-",
            data=POSITIONS,
        )
    lab.compose("up", "-d", "--no-deps", "--wait", "postgres")
    # The administrator exists already, with the password from the restored secrets.
    roles = [
        line for line in (backup / "roles.sql").read_text(encoding="utf-8").splitlines() if " hia_admin" not in line
    ]
    psql(project, "\n".join(roles), "postgres")
    with (backup / "database.dump").open("rb") as file:
        run(
            "docker",
            "exec",
            "-i",
            f"{project}-postgres-1",
            "pg_restore",
            "-U",
            "hia_admin",
            "-d",
            "postgres",
            "--clean",
            "--if-exists",
            "--create",
            "--exit-on-error",
            data=file,
        )
    restored = fingerprint(project)
    if different := [name for name, value in manifest["tables"].items() if restored.get(name) != value]:
        raise SystemExit(f"The restored database differs from the backup: {', '.join(different)}")
    print(
        f"Restored {len(manifest['tables'])} tables with {sum(count for count, _ in manifest['tables'].values())} rows, identical to the backup."
    )
    return manifest


def test(backup, *files):
    """Restore into a copy with its own project name and port, start it and compare it with the backup."""
    backup, work = backup.resolve(), Path(tempfile.gettempdir()).resolve() / TEST
    infrastructure = work / "infrastructure"
    if work.exists():
        raise SystemExit(f"{work} exists already. Remove it if no other test is running.")
    shutil.copytree(
        ROOT / "infrastructure",
        infrastructure,
        ignore=shutil.ignore_patterns("secrets", "runtime", "logs", "state", "buffer", "instances", "__pycache__"),
    )
    override = work / "override.yaml"
    override.write_text(
        f'services:\n  web-api:\n    ports: !override ["127.0.0.1:{TEST_PORT}:3100"]\n', encoding="utf-8"
    )
    lab = manage.Lab(
        project=TEST, infrastructure=infrastructure, files=("compose.yaml", "compose.dual.yaml", *files, str(override))
    )
    try:
        manifest = restore(backup, lab)
        pairs = lab.everything().values()
        lab.compose("up", "-d", "--no-deps", "--wait", "rabbitmq")
        lab.compose("up", "-d", "--no-deps", "--wait", "raw-event-worker", "web-api", "backend-ingestion")
        lab.compose("up", "-d", "--no-deps", *(collector for _, collector in pairs))
        time.sleep(20)
        events = lambda: int(psql(TEST, "SELECT count(*) FROM hia.raw_events"))
        repeats = lambda: int(
            psql(
                TEST,
                "SELECT count(*) FROM (SELECT 1 FROM hia.raw_events GROUP BY source_id, raw_event::text HAVING count(*) > 1) d",
            )
        )
        # The honeypots are not started yet, so any new event was read a second time.
        stored, now, repeated = manifest["tables"]["raw_events"][0], events(), repeats()
        if now != stored:
            raise SystemExit(f"RESTORE TEST FAILED: the collectors read {now - stored} events a second time")
        earlier = {
            source: int(psql(TEST, f"SELECT count(*) FROM hia.raw_events WHERE source_id = '{source}'"))
            for source in lab.everything()
        }
        lab.compose("up", "-d", "--no-deps", *(honeypot for honeypot, _ in pairs))
        wait(lambda: events() > stored, 60, "No new event was stored after the restore")
        time.sleep(5)
        # A file server does not record a connection without a login, but every OpenCanary records its own start.
        count = lambda source: int(psql(TEST, f"SELECT count(*) FROM hia.raw_events WHERE source_id = '{source}'"))
        for instance_id, (honeypot, _) in lab.everything().items():
            if instance_id == "cowrie-lab" or instance_id.startswith("ssh-server-"):
                before = count(instance_id)
                run(
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    f"{TEST}_{'cowrie_lab' if honeypot == 'cowrie' else honeypot}",
                    "--memory",
                    "64m",
                    "--entrypoint",
                    "/cowrie/cowrie-env/bin/python3",
                    PYTHON,
                    "-c",
                    f"import socket;s=socket.create_connection(('{honeypot}',2222),5);s.recv(64);s.close()",
                )
                wait(
                    lambda: count(instance_id) > before,
                    60,
                    f"No new event of {instance_id} was stored after the restore",
                )
            else:
                wait(
                    lambda: count(instance_id) > earlier[instance_id],
                    60,
                    f"No new event of {instance_id} was stored after the restore",
                )
        time.sleep(3)
        duplicates = repeats()
        if duplicates != repeated:
            raise SystemExit(f"RESTORE TEST FAILED: {duplicates} repeated events instead of {repeated}")
        urllib.request.urlopen(
            f"http://127.0.0.1:{TEST_PORT}/ready", timeout=10
        ).close()  # Fails unless it answers 200.
        print(
            f"Nothing was read twice, {events() - stored} new events from {len(pairs)} honeypots were stored, and the website is ready."
        )
        print("RESTORE TEST PASSED")
    finally:
        try:
            lab.compose("down", "--volumes", "--timeout", "20")
        except RuntimeError as error:
            print(f"The copy could not be removed completely: {error}", file=sys.stderr)
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("create").add_argument("--output", type=Path, default=ROOT.parent / "hia-backups")
    for name in ("check", "test", "restore"):
        actions.add_parser(name).add_argument("backup", type=Path)
    options = parser.parse_args()
    if options.action == "create":
        create(options.output, manage.Lab())
    elif options.action == "check":
        manifest = check(options.backup)
        print(f"Complete and undamaged. Created {manifest['createdAt']} from commit {manifest['commit'][:7]}.")
    elif options.action == "test":
        test(options.backup)
    else:
        restore(options.backup.resolve(), manage.Lab())
        print("Now start the laboratory as described in docs/setup.md.")


if __name__ == "__main__":
    sys.exit(main())
