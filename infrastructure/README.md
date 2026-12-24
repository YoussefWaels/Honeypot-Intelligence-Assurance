# Honeypot laboratory infrastructure

> **Current operation:** Phase 4 replaces the earlier in-memory sink and laboratory report with RabbitMQ. Earlier Phase 2 and Phase 3 ingestion commands and results below are historical; use the [current Phase 4 startup and recovery instructions](#stage-43--durable-ingestion-sink) for the running dual pipeline. Do not run the retired Stage 2.5 sink verifier.

This configuration prepares one Cowrie SSH honeypot on Docker Desktop for local laboratory use. The honeypot uses the simulated Linux shell and filesystem, with JSON audit events retained in Docker volumes. Run the PowerShell commands below from the repository root. Stage 2.1 covers configuration and pre-start validation. [Stage 2.2](#stage-22-runtime-and-event-verification) covers the repeatable SSH authentication and log persistence test. [Stage 2.3](#stage-23-fluent-bit-log-collection) adds isolated Fluent Bit log collection and local verification of exact raw event lines.

[Stage 2.5](#stage-25-end-to-end-cowrie-to-backend-integration) describes the verified Cowrie HTTPS pipeline. [Stage 3.1](#stage-31-opencanary-honeypot-configuration) describes the opt-in OpenCanary configuration and its pre-start review. [Stage 3.2](#stage-32-opencanary-runtime-verification) covers its repeatable HTTP/FTP runtime and persistence verification.

## Configuration and image

| Setting | Value |
| --- | --- |
| Compose project and service | `hia-cowrie-lab` / `cowrie` |
| Official image | `cowrie/cowrie:3.1.12` |
| Image index digest | `sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284` |
| Shell backend | `shell` (simulated commands and filesystem) |
| SSH listener | TCP 2222 inside the lab network |
| Telnet listener | Disabled (TCP 2223 when enabled later) |
| Authentication | `UserDB` with one synthetic root login |
| Hostname | `cowrie-lab` |
| Runtime user and group | `999:999` |

The stable release was published on 14 December 2026. The version and digest are pinned together in [compose.yaml](compose.yaml), so later changes to the registry tag cannot silently change the image. The pinned index includes both Linux amd64 and arm64 manifests. Use the official [Cowrie release](https://github.com/cowrie/cowrie/releases/tag/v3.1.12) and [Docker Hub repository](https://hub.docker.com/r/cowrie/cowrie/tags) when reviewing future upgrades.

The configuration and synthetic user database in `cowrie/` are mounted individually and read-only into the image's existing `etc` directory. [cowrie.cfg](cowrie/cowrie.cfg) overrides the bundled defaults, and [userdb.lab.txt](cowrie/userdb.lab.txt) supplies the fake login `root` with password `hia-cowrie-lab-only`. This is a public, synthetic test value for the emulated shell. Use only invented credentials and benign commands during laboratory sessions. The application runs as the image's dedicated UID/GID, independently of the fake shell login. See the [Cowrie configuration and installation guide](https://docs.cowrie.org/en/stable/INSTALL.html).

## Pre-start isolation review

Check the rendered configuration before any future deployment.

| Control | Configuration and reason |
| --- | --- |
| Network attachment | Only `cowrie_lab`, with `driver: bridge` and `internal: true`. Docker prevents connections to other networks and provides no external default route. |
| Docker host gateway | IPv4 gateway mode `isolated` leaves the bridge without a host gateway address. Masquerading and IPv6 are disabled. The installed Docker Engine 29.10.2 supports isolated gateway mode. |
| Host port publication | No `ports` or host network mode. The image declares TCP 2222 and 2223 as metadata, which does not publish either port. |
| DNS | Upstream DNS is set to `127.0.0.1` in the container namespace, where no external DNS resolver is configured. Docker's embedded service discovery remains available on the lab network. |
| Privileges | `privileged: false`, UID/GID `999:999`, all Linux capabilities dropped, `no-new-privileges` enabled. |
| Filesystem | Read-only root filesystem and configuration binds, named writable volumes for Cowrie data, a 16 MiB temporary filesystem with `noexec`, `nosuid` and `nodev`. There are no Docker socket or device mounts. |
| Application | Simulated shell, SSH forwarding/redirect/tunneling and SFTP disabled, JSON output enabled. Remote output plugins use their disabled defaults. |
| Lifecycle | Manual startup and shutdown (`restart: "no"`). |

The network and gateway behavior are described in Docker's [internal networking](https://docs.docker.com/compose/how-tos/networking/#internal-networks), [gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes) and [DNS configuration](https://docs.docker.com/engine/network/#dns-services) documentation. Keep Cowrie exclusively on this network, and use only trusted, isolated laboratory clients for future tests. The shell emulates download commands, but the network prevents connections to external download targets. Do not use real credentials, upload malicious samples or request malicious downloads.

## Persistent files and log access

Cowrie 3.1.12's image metadata declares `/cowrie/cowrie-git` as its working directory and declares `etc` and `var` volumes. Inspection of the downloaded image layers confirmed that the following directories exist and are owned by UID/GID 999. The bundled `cowrie.cfg.dist` defines the relative JSON location `var/log/cowrie/cowrie.json`, consistent with the [Cowrie file reference](https://docs.cowrie.org/en/stable/README.html#files-of-interest).

| Compose volume | Container path | Purpose |
| --- | --- | --- |
| `cowrie_logs` | `/cowrie/cowrie-git/var/log/cowrie` | `cowrie.json` and rotated event logs |
| `cowrie_state` | `/cowrie/cowrie-git/var` | SSH host keys, session logs and runtime data |
| `cowrie_etc` | `/cowrie/cowrie-git/etc` | Image configuration directory with the read-only lab file mounts |

Docker populates new named volumes from their corresponding image directories, preserving the initial directory ownership needed by the non-root process. The separate log volume is mounted within the state directory. The full Docker volume names have the `hia-cowrie-lab_` prefix. For details, see [Docker volumes](https://docs.docker.com/engine/storage/volumes/).

The JSON output is newline-delimited JSON, with UTC timestamps and one event per line. The official image starts Twisted in the foreground with a stdout logger. Use `docker compose logs` for process diagnostics and `cowrie.json` for audit events. Session recordings are stored in `var/lib/cowrie/tty`, generated SSH host keys in `var/lib/cowrie`, and any captured files in `var/lib/cowrie/downloads`, under the state volume. Logs may contain the supplied test credentials and session input. Keep exports and runtime data local and out of Git.

After a future startup, copy the current JSON file from the container when it exists.

```powershell
New-Item -ItemType Directory -Force infrastructure/cowrie/logs
docker compose -f infrastructure/compose.yaml cp cowrie:/cowrie/cowrie-git/var/log/cowrie/cowrie.json infrastructure/cowrie/logs/cowrie.json
Get-Content infrastructure/cowrie/logs/cowrie.json -Tail 20
```

For the structured contents of the last 20 events, use the following command after events have been recorded.

```powershell
Get-Content infrastructure/cowrie/logs/cowrie.json -Tail 20 | ForEach-Object { $_ | ConvertFrom-Json }
```

## Resource budget

| Resource | Initial setting |
| --- | --- |
| Container RAM | 512 MiB hard limit (536,870,912 bytes) |
| Memory plus swap | 512 MiB, disabling additional container swap |
| CPU | 0.5 logical CPU |
| Process/thread limit | 128 |
| Temporary filesystem | Up to 16 MiB, subject to the container memory limit |
| Docker stdout/stderr retention | 3 rotating files, each 10 MiB |

The laptop has 8 GB physical RAM and Docker Desktop is configured for 2 GB RAM and two logical CPUs. The engine reported 1,998,585,856 bytes (about 1.86 GiB) of available memory and two CPUs during validation. Cowrie's initial limits leave most of that budget available for Docker overhead and other development work. Simulated shell mode avoids the virtual machines required by a backend pool. No resource limit adjustment was necessary in either Stage 2.1 or Stage 2.2. Manual testing reported approximately 52 MiB of idle RAM usage. The Stage 2.2 runtime measurements are recorded below.

The image's reported local size is about 389 MiB. The separate persistent JSON and session logs can grow with activity. Monitor volume usage periodically with `docker system df -v`; the Docker logging driver limits apply to process output only. Monitor memory, CPU and `OOMKilled` during benign tests before considering a limit increase.

## Validation before startup

Run these commands to validate without creating or starting a Cowrie container.

```powershell
docker version
docker compose version
docker compose -f infrastructure/compose.yaml config --quiet
docker compose -f infrastructure/compose.yaml config
docker buildx imagetools inspect cowrie/cowrie:3.1.12
docker compose -f infrastructure/compose.yaml pull cowrie
$cowrieImage = 'cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284'
docker image inspect $cowrieImage --format '{{json .Config}}'
docker ps -a --filter label=com.docker.compose.service=cowrie
```

The manifest has the pinned index digest and an amd64 child manifest `sha256:2b99ade777711b59968144b65c2e51b2da0b79734faeec93b16d9cea11872248`. The local image inspection reports version `v3.1.12`, source revision `484021d30e339b248421a1d68073534256a218c6`, Linux amd64 and the expected non-root configuration. Review the resolved network, security settings and mounts in `docker compose config` against the table above.

Stage 2.1 validation on 20 December 2026 used Docker Desktop 4.103.0, Engine 29.10.2 and Compose v5.8.1. The registry manifest and downloaded image matched the digest, Compose configuration validation succeeded, and the INI settings and synthetic user database passed static checks. Inspection of the image archive confirmed that all overrides are recognized by the packaged configuration and `output_jsonlog` is the sole enabled output plugin. Phase 1 backend typecheck, build and all 11 existing tests passed. Final Docker inspection confirmed that no Cowrie container, lab network or project volume had been created. Runtime startup, SSH authentication, actual JSON event generation, filesystem permissions under mounted volumes, egress checks and observed resource use remain for a later authorized laboratory run.

## Startup

After completing the pre-start review, launch Cowrie using the locally verified image.

```powershell
docker compose -f infrastructure/compose.yaml up -d --pull never cowrie
docker compose -f infrastructure/compose.yaml ps
docker compose -f infrastructure/compose.yaml logs --tail 50 cowrie
```

Inspect the running container and network.

```powershell
$cowrieId = docker compose -f infrastructure/compose.yaml ps -q cowrie
docker inspect --format '{{.Config.User}} privileged={{.HostConfig.Privileged}} readonly={{.HostConfig.ReadonlyRootfs}}' $cowrieId
docker inspect --format 'cap_drop={{json .HostConfig.CapDrop}} security_opt={{json .HostConfig.SecurityOpt}} memory={{.HostConfig.Memory}} nano_cpus={{.HostConfig.NanoCpus}}' $cowrieId
docker inspect --format '{{json .HostConfig.PortBindings}}' $cowrieId
docker inspect --format '{{json .NetworkSettings.Networks}}' $cowrieId
docker inspect --format '{{json .Mounts}}' $cowrieId
docker network inspect hia-cowrie-lab_cowrie_lab
docker stats --no-stream $cowrieId
```

Expect UID/GID 999, no published port bindings, the isolated internal network as the sole network, and the three named volumes plus two read-only file binds. Docker may display the image's exposed ports `2222/tcp` and `2223/tcp` in `ps` output without host port mappings. An external connection should be unavailable. Check that SSH listens on container port 2222, and use an isolated SSH laboratory client attached only to `hia-cowrie-lab_cowrie_lab` for future simulated sessions. A benign login and commands such as `pwd` and `whoami` should generate audit events including `cowrie.session.connect`, `cowrie.login.success`, `cowrie.command.input` and `cowrie.session.closed`. See the [Cowrie event reference](https://docs.cowrie.org/en/stable/OUTPUT.html).

## Shutdown

Stop Cowrie while retaining the stopped container and its volumes.

```powershell
docker compose -f infrastructure/compose.yaml stop cowrie
docker compose -f infrastructure/compose.yaml ps -a
```

To remove the container and network while retaining the logs and state, use the following command. Keep the named volumes for subsequent runs.

```powershell
docker compose -f infrastructure/compose.yaml down
```

## Enabling Telnet later

When Telnet testing is authorized, change `enabled = false` to `enabled = true` only under `[telnet]` in `cowrie/cowrie.cfg`. Its existing `listen_endpoints` setting uses container TCP port 2223. Review the rendered Compose configuration again and recreate the service using the following commands.

```powershell
docker compose -f infrastructure/compose.yaml config --quiet
docker compose -f infrastructure/compose.yaml up -d --force-recreate --pull never cowrie
```

Continue to use only the isolated network for Telnet tests. The named volumes retain existing SSH audit data and the SSH listener stays enabled.

## Stage 2.2 runtime and event verification

### Test mechanism

The laboratory verifier uses the existing pinned Cowrie image as a temporary SSH client with its entrypoint overridden to run [ssh_lab_client.py](cowrie/ssh_lab_client.py). The image already includes Python and Twisted Conch 26.10.0, which provides the SSH client protocol. Both Paramiko and AsyncSSH are absent. The host-side [verify_runtime.py](cowrie/verify_runtime.py) requires only the local Python standard library and Docker CLI. All operations use the local Docker engine and the previously downloaded image.

The client runs as UID/GID 999 on the existing `hia-cowrie-lab_cowrie_lab` network, with its root filesystem read-only, capabilities dropped, privilege escalation disabled, and no host port publication. Temporary memory limits are 128 MiB RAM including swap, 0.25 CPU and 64 processes/threads. Read-only temporary mounts cover the image's declared data volume paths so the client has no access to Cowrie's persistent volumes. It receives the current Cowrie container's internal IPv4 address and public SSH host keys from Docker inspection and a local read of the public key files. The client validates the server's key before attempting authentication.

The client reads the configured synthetic username and password from the verifier via standard input. It makes two password requests on one SSH connection, first using the configured test password with `-invalid` appended and then using the configured test password. After authentication succeeds, it closes the connection immediately. The client has a 20-second overall connection timeout and a fixed two-password sequence. No shell commands, file transfers, arbitrary destinations or additional authentication attempts are part of the test.

### Repeatable procedure

With Cowrie running and no other laboratory clients generating events, run from the repository root in PowerShell. Python is the existing local installation used to orchestrate Docker commands.

```powershell
docker compose -f infrastructure/compose.yaml ps
python infrastructure/cowrie/verify_runtime.py
```

The verifier performs the following checks in order.

1. Inspect the running container and existing internal network to verify the pinned image, security settings, resource limits and named volumes.
2. Read and validate all current and rotated `cowrie.json` records and read the generated public host keys.
3. Run the temporary client on the laboratory network with `--pull never` and `--rm`. Verify its removal after it exits, including cleanup if the client fails.
4. Find the newly recorded SSH events, check the synthetic credentials against the expected failed and successful outcomes, and confirm that the connection, login attempts and closure share one session identifier and source IP in chronological order.
5. Once event verification passes, recreate Cowrie with `docker compose up -d --force-recreate --pull never --no-deps cowrie`. Confirm its container ID changed, its three named volumes and public host keys are unchanged, its SSH listener returned and every pre-recreation NDJSON record is still present. The verifier compares the full raw JSON records, including duplicate occurrences, in current and rotated logs.
6. Report the results and resource usage. Cowrie remains running. The script exits with a non-zero status if a check fails.

Each run performs one failed and one successful login and briefly interrupts Cowrie during recreation. Run it only when the isolated laboratory is idle. The test retains all events and does not remove or reset any named volume. The verifier reads event records into memory and reports event IDs, session IDs and timestamps without writing the supplied passwords or raw records to host files.

To inspect the final service and verify that the temporary client has been removed, run the following commands.

```powershell
docker compose -f infrastructure/compose.yaml ps
docker network inspect hia-cowrie-lab_cowrie_lab
docker ps -a --filter name=hia-cowrie-stage22-
docker volume ls --filter label=com.docker.compose.project=hia-cowrie-lab
```

### Validation results – 20 December 2026

| Check | Observed result |
| --- | --- |
| Initial JSON records | 2 existing manual-test records |
| SSH password attempts | 2 total (one rejected, one accepted) |
| Session correlation | All 6 new records used session `2fc009b99c5d`, source `172.18.0.2`, protocol `ssh` |
| Record persistence | 8 of 8 complete NDJSON records retained after recreation, including both previous records |
| Previous container ID | `5c965df5edbe` |
| Recreated container ID | `a7ef8df8e1c5` |
| Named volumes | `hia-cowrie-lab_cowrie_etc`, `hia-cowrie-lab_cowrie_state`, `hia-cowrie-lab_cowrie_logs` retained |
| Server public host keys | All three retained |
| Runtime isolation | Pinned image, internal isolated gateway, no host port bindings, non-root user, dropped capabilities, read-only root and file binds, DNS, temporary filesystem and resource controls verified after recreation |
| Client cleanup | No `hia-cowrie-stage22-` container remains; Cowrie is the sole network member and only its three named volumes remain |
| Image downloads | None |
| Post-recreation SSH listener | Running on container TCP 2222; Cowrie was not OOM-killed |

All six new events from the test session were observed in `cowrie.json`.

| Timestamp (UTC) | Event ID |
| --- | --- |
| `18:13:43.991846` | `cowrie.session.connect` |
| `18:13:43.992544` | `cowrie.client.version` |
| `18:13:43.993140` | `cowrie.client.kex` |
| `18:13:44.047966` | `cowrie.login.failed` |
| `18:13:45.054985` | `cowrie.login.success` |
| `18:13:45.057943` | `cowrie.session.closed` |

The login event fields matched the expected synthetic username and intentionally invalid or configured password. The complete record comparison passed after the container replacement.

| Resource observation | Measured value |
| --- | --- |
| Cowrie before the test (idle snapshot) | 58.39 MiB / 512 MiB |
| Temporary client process peak RSS | 47.2 MiB |
| Cowrie after recreation (idle snapshot) | 45.48 MiB / 512 MiB |
| Cowrie after recreation (CPU snapshot) | 0.00% |

The temporary client's peak RSS is its Python process measurement, while Cowrie's measurements come from `docker stats`. Both stayed comfortably within their configured memory limits. Stage 2.2 passed without resource adjustments.

## Stage 2.3 Fluent Bit log collection

### Image and isolation

The official `fluent/fluent-bit:5.2.2` image was selected on 20 December 2026 from the stable 5.2 release series. The release was published on 15 December 2026. Docker Hub returned the OCI index digest `sha256:eea52a2acac36efb36a1c19b14adce3b739ac2fe75aaa1a2cb6947a314db4caa`, and the Linux amd64 manifest digest is `sha256:a89aaa408d1b7927778787ab1f503bc6fc21be218baf15cbe37ea364eacd13bf`. The local image inspection and executable version matched the selected release and digest. See the [official release](https://github.com/fluent/fluent-bit/releases/tag/v5.2.2) and [official container documentation](https://docs.fluentbit.io/manual/installation/downloads/docker).

| Control | Configuration |
| --- | --- |
| Service / profile | `fluent-bit` / `verification` |
| Network | `network_mode: none` (loopback only), no published host ports |
| Execution account | Image's distroless `nonroot` account, UID/GID `65532:65532`, supplementary group `999` |
| Privilege controls | Unprivileged, read-only root filesystem, all capabilities dropped, `no-new-privileges` |
| Cowrie log mount | `cowrie_logs` at `/cowrie-logs`, read-only |
| Collector state | `fluent_bit_verify_state` at `/home/nonroot`, writable |
| Configuration mount | [verification.conf](fluent-bit/verification.conf) at `/fluent-bit/etc/verification.conf`, read-only |
| Other mounts | 8 MiB temporary filesystem with `noexec`, `nosuid` and `nodev` |
| Memory and CPU | 128 MiB RAM including swap, 0.25 CPU, 64 processes/threads |
| Lifecycle | Manual startup/shutdown, 15-second Docker stop grace period |

The image declares root as its default user, but inspection confirmed its `nonroot` account and `/home/nonroot` directory owned by UID/GID 65532 with mode `0700`. Docker initializes the new verification state volume from this directory, allowing Fluent Bit to create its SQLite database and filesystem buffer as the dedicated account. The Cowrie JSON file was owned by UID/GID 999 with mode `0664`. The supplementary group grants the collector targeted read access to group-readable logs without changing Cowrie's file modes or ownership. The source volume is read-only, and the collector receives neither the Cowrie state volume nor its configuration volume. No root initialization, permission broadening, privileged container or Docker socket mount is required.

### Raw event collection and buffering

Fluent Bit's Tail input watches the exact active file `/cowrie-logs/cowrie.json` in the shared log volume. With no parser or multiline processing configured, the input's `Key raw_event` setting stores each accepted line as a string. The consumed line delimiter is excluded. For example, an original line such as `{"eventid":"cowrie.session.connect", "timestamp":"2001-01-01T00:00:00Z"}` is emitted with that exact text as the value of `raw_event`. The stdout output encodes the outer record as JSON Lines and disables its additional output timestamp. JSON string quoting and escaping in that outer wrapper protect the original text, which must be compared after decoding the wrapper. The original event JSON is preserved without parsing or reserialization by the collector. See the [Tail](https://docs.fluentbit.io/manual/data-pipeline/inputs/tail) and [standard output](https://docs.fluentbit.io/manual/data-pipeline/outputs/standard-output) documentation.

| Setting | Behavior |
| --- | --- |
| `Read_From_Head On` | Collect the existing active log on the first run, with no stored offset |
| `Read_Newly_Discovered_Files_From_Head On` | Read a newly discovered active file from its beginning |
| `DB /home/nonroot/tail.db` | Persist SQLite file identity and byte offsets across restarts |
| `DB.Sync Full`, `DB.Journal_Mode WAL`, `DB.Locking On` | Synchronize checkpoint writes and use local exclusive database access |
| `DB.Compare_Filename On` | Compare inode and filename when recovering offsets |
| `Refresh_Interval 2`, `Rotate_Wait 30` | Discover active-file changes and retain a rotated open file briefly for late writes |
| `Buffer_Chunk_Size 32768`, `Buffer_Max_Size 262144` | Limit the per-file read buffer to 256 KiB |
| `Skip_Long_Lines On` | Skip an oversized line that cannot fit in the buffer, then continue collecting subsequent lines |
| Static/event batch size | 1 MB per processing iteration for existing and newly appended data |
| Filesystem buffering | `/home/nonroot/buffer`, full synchronization, checksum enabled, 8 up chunks, 8 MB backlog-memory limit |
| `Storage.Total_Limit_Size 32M` | Limit the local output's logical filesystem queue to 32 MB; oldest queued chunks can be discarded at the limit |
| Output and flush | Local stdout JSON Lines, one worker, 1-second flush interval |
| Docker output retention | Three rotating 10 MB files, managed by the Docker local logging driver |

The 8 up-chunk limit controls the buffering layer's memory residency, with the container memory limit providing the hard overall bound. The logical filesystem queue limit is independent of the Cowrie source file and SQLite database growth. A record that exceeds the Tail buffer capacity, including its delimiter and processing overhead, is skipped with a diagnostic rather than being divided into shorter events. Its original line remains in Cowrie's source log. The test confirmed that later records continue to be collected. See [Fluent Bit buffering](https://docs.fluentbit.io/manual/data-pipeline/buffering.md).

The active-file-only path follows Fluent Bit's rotation guidance, avoiding matching renamed archives and rereading them as new files. Live rename-and-create rotation and a late write to the old inode were verified on a disposable Docker-managed volume. Rotation during a long collector outage may leave unread data in an archival file that the active-file path does not match. A separate deliberate archival backfill will be needed for such data, and any future production ingestion plan must address buffer overflow, oversized lines, rotation during outages, retries and abrupt failures. The controlled clean restart test demonstrates checkpoint recovery with zero extra records for this test window. It does not establish exactly-once delivery.

### Verification state and lifecycle

The `verification` profile enables the temporary collector explicitly, leaving Cowrie's normal startup command and isolation configuration intact. Its stdout output is retained by the Docker logging driver for local inspection. Because these records contain the original event text, keep the verification output local and handle it as log data.

The state volume `hia-cowrie-lab_fluent_bit_verify_state` contains the Tail database, SQLite WAL-related files and buffered chunks. Future HTTP forwarding must use a separate, fresh ingestion volume and database, with `Read_From_Head On` for the then-current active log and an explicit strategy for archived files. Reusing the verification database would resume from offsets recorded for stdout and could skip events that have never reached the ingestion endpoint.

With Cowrie running, execute the following commands from the repository root in PowerShell. The optional profile targets Fluent Bit explicitly and its startup uses the already verified image.

```powershell
docker compose -f infrastructure/compose.yaml --profile verification config --quiet
docker compose -f infrastructure/compose.yaml --profile verification pull fluent-bit
docker compose -f infrastructure/compose.yaml --profile verification up -d --pull never --no-deps fluent-bit
docker compose -f infrastructure/compose.yaml --profile verification ps
```

Inspect the local output while the log data is needed for verification.

```powershell
docker compose -f infrastructure/compose.yaml --profile verification logs --tail 20 fluent-bit
$collectorId = docker compose -f infrastructure/compose.yaml --profile verification ps -q fluent-bit
docker inspect $collectorId
docker stats --no-stream $collectorId
```

Stop or restart only the collector while retaining its verification state and Docker log history.

```powershell
docker compose -f infrastructure/compose.yaml --profile verification stop fluent-bit
docker compose -f infrastructure/compose.yaml --profile verification start fluent-bit
```

### Repeatable runtime test

Run [verify_collection.py](fluent-bit/verify_collection.py) with the existing local Python installation while both services are running and the laboratory is idle.

```powershell
python infrastructure/fluent-bit/verify_collection.py
```

The script uses a disposable Docker-managed volume, network-disabled collector and short-lived writer to test raw whitespace, unusual field order, UTF-8 text, the original timestamp, a deliberately oversized synthetic record and rename-and-create rotation. The fixture uses the same collector configuration and an anonymous state volume, and the actual Cowrie logs are untouched by fixture writes. The test removes its disposable containers and volumes when finished.

The script then compares the complete active Cowrie source records to the decoded `raw_event` values byte-for-byte in order, verifies a temporary laboratory client can open and close an SSH connection without authenticating, and checks the two resulting events. It stops Fluent Bit gracefully, reads a temporary copy of its SQLite checkpoint and confirms the byte offset equals the complete source log size. A second harmless connection occurs while Fluent Bit is stopped. The script restarts the same collector container, waits for both offline records, and checks the updated output against the source line sequence and counts after additional flush cycles. Finally, it confirms Cowrie's container, named volumes, SSH listener and isolation settings have been preserved, then reports resource measurements. Both services remain running.

Repeat the controlled test while the same verification collector and its output history are retained, the active source file has not rotated, and no other clients are writing events. Docker output retention and a previous rotation or collector recreation can prevent a later full-history stdout comparison. A fresh verification instance with a separate verification checkpoint is required for another full active-file backfill test in that situation. No production checkpoint may be reused or removed for verification.

### Validation results – 20 December 2026

| Check | Observed result |
| --- | --- |
| Image verification | Fluent Bit 5.2.2, manifest and local digest matched, Linux amd64 |
| Configuration checks | Compose validation and Fluent Bit binary dry-run passed without warnings |
| Initial collection | 8 existing Cowrie records, 8 exact `raw_event` matches |
| Online harmless connection | Session `c4822027d4eb`, 2 exact matches (connect and close) |
| Clean shutdown | Exit code 0; persisted SQLite offset 4,542 bytes, equal to complete source bytes at shutdown |
| Connection while collector stopped | Session `8985521e17b9`, 2 new events collected after restart |
| Final raw-event comparison | 12/12 records, 5,213 original content bytes, correct order and zero extra records |
| Raw fixture | Whitespace, field order, UTF-8, escaped characters and original timestamps retained exactly |
| Oversized fixture | A 300,016-byte record skipped; subsequent normal-sized record retained |
| Rotation fixture | New active-file and late old-file records both collected once |
| Isolation | Network mode `none`, no published ports, non-root user, dropped capabilities, read-only Cowrie log mount, verification-only state mount |
| Cowrie continuity | Container `a7ef8df8e1c5` remained running, with original volumes and SSH isolation controls retained |
| Collector continuity | Container `07ccd44eb1e9` resumed using the original verification state volume |
| Temporary test resources | All disposable clients, fixture collector and fixture volumes removed |

The first rotation fixture used a Windows host bind mount and did not pass the exact comparison after rotation. A disposable Linux Docker-managed volume was used for the successful test because it matches the actual Cowrie log volume's filesystem semantics. No writes were made to real Cowrie logs by the fixture.

| Resource observation (post-restart idle snapshots) | Actual use | Configured limit |
| --- | --- | --- |
| Fluent Bit memory | 4.883 MiB | 128 MiB |
| Fluent Bit CPU | 0.05% | 0.25 CPU |
| Cowrie memory | 45.52 MiB | 512 MiB |
| Cowrie CPU | 0.00% | 0.5 CPU |

Neither service was OOM-killed. The combined hard memory budget remains 640 MiB and the CPU limit totals 0.75 logical CPU, within the Docker Desktop allocation of 2 GB RAM and two logical processors. Stage 2.3 passed without resource limit adjustments.

## Stage 2.5 end-to-end Cowrie-to-backend integration

### Network, image and resource boundaries

The opt-in `ingestion` Compose profile adds `backend-ingestion` and `fluent-bit-ingestion`. They share only `hia-cowrie-lab_ingestion_lab`, an internal IPv4 bridge with isolated gateway mode and masquerading disabled. Cowrie stays on its original `cowrie_lab` network and its service configuration and resource limits are unchanged. The collector reads `cowrie_logs` read-only and has no direct Cowrie network attachment. All services use non-root accounts, read-only root filesystems, dropped capabilities and no-new-privileges. No host ports, privileged containers or Docker socket mounts are used.

| Service | Account | Memory / CPU limits | Necessary mounts |
| --- | --- | --- | --- |
| Cowrie | 999:999 | 512 MiB / 0.5 CPU | Original three volumes and read-only configuration |
| Backend ingestion | 1000:1000, group 999 | 256 MiB / 0.5 CPU | Server certificate, private key and source digest registry, read-only |
| Fluent Bit ingestion | 65532:65532, group 999 | 128 MiB / 0.25 CPU | Cowrie logs read-only, ingestion state writable, CA and configuration read-only |

The [backend Dockerfile](../backend/Dockerfile) uses the official Node.js 24.24.0 bookworm-slim LTS image, pinned to OCI index digest `sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202` (amd64 manifest `sha256:1e2a191da7ef812346099744c3eabe9206ad21fdde53e9c2f5d2eaa76aeb60e0`). The multi-stage build uses `npm ci` with the committed lockfile, compiles TypeScript, prunes development dependencies and copies only the built application and runtime dependencies. The backend build context excludes environment files and installed host dependencies. Build and image pulls require network access; the running ingestion services do not. See the [Node.js release](https://nodejs.org/en/blog/release/v24.24.0) and [official Node image](https://hub.docker.com/_/node/).

### Local certificates and credentials

From the repository root, generate the laboratory material once. The [generator](ingestion/generate_secrets.py) uses the Python cryptography library already present in the pinned Cowrie image inside an automatically removed, network-disabled container, without installing packages. All secret generators start that container through [`offline.py`](offline.py). It writes a 30-day RSA laboratory CA certificate and a server certificate with DNS SAN `backend-ingestion`, with the server private key, a random 32-byte integration token in a generated Fluent Bit output include and its SHA-256 digest registry for the backend. TLS files are stored in `secrets/tls-v2`, and the CA private key is ephemeral and discarded. The generator refuses to overwrite an existing secret directory. All generated files are in the ignored `infrastructure/ingestion/secrets/` directory; do not display, export or commit their contents.

```powershell
python infrastructure/ingestion/generate_secrets.py
```

Files are created with mode `0640`, owned by the helper UID/GID 999. The two non-root services are granted supplementary group 999 and receive only their required individual read-only file mounts. This preserves Cowrie's ownership and permissions. On the Windows Docker Desktop laboratory, initial mode `0600` prevented the non-root services from reading their files; targeted group access resolved the startup failure. Keep the local secret directory accessible only to authorized workstation users. Rotate expired material or compromised credentials as a separate controlled operation and keep the CA trust and server identity consistent.

The [ingestion configuration](fluent-bit/ingestion.conf) uses the same unparsed Tail raw string behavior as Stage 2.3 and includes the generated HTTP output from [the template](fluent-bit/http-output.conf.template). The output sends JSON arrays to `https://backend-ingestion:8443/api/v1/ingestion/events`, with Basic credentials, TLS and CA/hostname verification enabled. The API listens only on HTTPS inside the ingestion container. TLS failures and incorrect authentication never authorize events. The backend report endpoint is enabled only for the HTTPS laboratory sink and is restricted by the actual loopback socket address. It returns SHA-256 fingerprints and trusted metadata, with no raw payloads or credentials.

The new `hia-cowrie-lab_fluent_bit_ingest_state` volume contains its own Tail database and filesystem buffer. Verification state is separate. The collector uses a 4-second HTTP response timeout, ten retries, scheduler base/cap 1/5 seconds, 32 MB logical output queue and 256 KiB maximum Tail file buffer. The earlier oversize and rotation limitations still apply. Long outages or overflowing buffers may lose/retry records; the process-local sink is limited to 256 records and 8 MiB, with no durable acknowledgement or deduplication. Backend restarts lose the laboratory receipts even when collector offsets persist, so repeat a full backfill only with intentionally fresh ingestion state and an idle bounded test source.

### Startup, testing and shutdown

Run from the repository root in PowerShell. If the verification collector is running, stop it first, keeping all volumes. Start Cowrie if stopped, build the backend and start only the ingestion services.

```powershell
docker compose -f infrastructure/compose.yaml --profile verification stop fluent-bit
docker compose -f infrastructure/compose.yaml up -d --pull never cowrie
python infrastructure/ingestion/generate_secrets.py
docker compose -f infrastructure/compose.yaml --profile ingestion config --quiet
docker compose -f infrastructure/compose.yaml --profile ingestion build backend-ingestion
docker compose -f infrastructure/compose.yaml --profile ingestion up -d --pull never --no-build --no-deps backend-ingestion fluent-bit-ingestion
python infrastructure/ingestion/verify_pipeline.py
```

Generate secrets only when the directory is empty, and reuse the existing files for subsequent launches. The verifier expects the active Cowrie log to fit the bounded sink and a running pipeline whose receipts include all current source lines. It uses the existing Stage 2.3 harmless TCP connection helper, compares expected SHA-256 fingerprints and trusted source metadata from the backend's internal HTTPS report, then pauses and unpauses only the backend to exercise a temporary unavailability. The test stops the real ingestion collector temporarily and substitutes disposable network-restricted Fluent Bit probes for the untrusted-CA and hostname-mismatch cases; the original collector is resumed with its offsets intact. The incorrect Basic credential is sent only to the HTTPS listener. A test repeat on the same running pipeline adds four connection/closure records. Run with no other active laboratory clients. A backend process restart invalidates this full-history receipt comparison; do not reuse an advanced checkpoint as proof of receipt after its sink is emptied.

Stop the collector first, followed by the backend and Cowrie when finished. Retain all named volumes and secret files.

```powershell
docker compose -f infrastructure/compose.yaml --profile ingestion stop fluent-bit-ingestion
docker compose -f infrastructure/compose.yaml --profile ingestion stop backend-ingestion
docker compose -f infrastructure/compose.yaml stop cowrie
```

### Results – 20 December 2026

| Verification | Observed result |
| --- | --- |
| Backend image | Official pinned Node.js 24.24.0, lockfile build passed |
| Existing infrastructure regressions | Stage 2.2 retained 18/18 records after recreation; Stage 2.3 matched 22/22 after restart |
| Initial ingestion | 22 existing source fingerprints, 22 accepted, zero duplicates |
| Live connection | 2 events from session `dce4527d50f2`, 24 accepted in total |
| Temporary API unavailability | Collector logged a retry while paused; 2 events from session `6dde295bc733` accepted after unpause |
| Final raw-event comparison | 26/26 original fingerprints matched, 26 accepted, zero duplicate receipts in the controlled test |
| Trusted attribution | All accepted events attributed to `cowrie-lab`, type `cowrie`, with server receipt times |
| TLS | Trusted CA and hostname accepted; untrusted CA and mismatched hostname rejected in HTTPS and actual Fluent Bit probes |
| Authentication | Incorrect credential returned HTTP 401; non-loopback report returned 404 |
| Runtime isolation | Original Cowrie isolation retained; ingestion network contained only backend and collector during operation |
| Regression tests | 56 backend tests passed, including the 50 from Stage 2.4; type check and production build passed |

Post-retry resource measurements from `docker stats` were 25.92 MiB / 0.00% CPU for backend, 5.926 MiB / 0.04% CPU for ingestion Fluent Bit and 45.48 MiB / 0.00% CPU for Cowrie. The redundant Stage 2.3 collector was stopped with its verification volume retained. Combined configured memory limits are 896 MiB and CPU limits 1.25 logical CPUs. Controlled retry recovery establishes neither durable delivery nor exactly-once processing. All 26 accepted events remain in the current backend process only.

## Stage 3.1 OpenCanary honeypot configuration

### Image and simulated services

The `opencanary` profile explicitly opts in to the additional laboratory service under the existing Compose project `hia-cowrie-lab`. The official stable [OpenCanary 0.9.10 release](https://github.com/thinkst/opencanary/releases/tag/v0.9.10) is available on [Thinkst's Docker Hub repository](https://hub.docker.com/r/thinkst/opencanary/tags). The image tag and index digest are pinned together in [compose.yaml](compose.yaml).

| Setting | Value |
| --- | --- |
| Official image | `thinkst/opencanary:0.9.10` |
| OCI index digest | `sha256:4e51338e3b6e349652b0604be656d9b8fc1cde2cd40409b2e956f1da3eb673a1` |
| Linux amd64 manifest | `sha256:02371e9960b59c06a8d8cb89c7439d28f90db401937a054c607cd25b309802ab` |
| Node ID and hostname | `opencanary-lab` |
| HTTP | TCP 8080, bundled `nasLogin` skin |
| FTP | TCP 2121, simulated login denial |
| Runtime account | `65534:65534` (nobody:nogroup) |
| Network | `hia-cowrie-lab_opencanary_lab` |
| Event volume | `hia-cowrie-lab_opencanary_logs` |

The index supports Linux amd64 and arm64. The locally downloaded Linux amd64 image reports an image size of about 1.72 GB and package version 0.9.10. Its default `opencanaryd --dev` launcher calls `sudo` when invoked by a non-root user. The Compose entry point instead invokes the same packaged Twisted application directly with `/opencanary/.venv/bin/twistd`, in the foreground, with PID-file creation and shutdown state serialization disabled. Both executable paths and the relevant Twisted options were confirmed in the downloaded image. Running under UID/GID 65534 from process creation permits all capabilities to be dropped. The direct Twisted invocation avoids the launcher's privilege and PID-file requirements, so a custom image build is unnecessary for this configuration. Runtime startup remains to be verified. See the [release launcher source](https://github.com/thinkst/opencanary/blob/v0.9.10/bin/opencanaryd).

[opencanary.conf](opencanary/opencanary.conf) is mounted read-only at `/etc/opencanaryd/opencanary.conf`, the release's first configuration search location. Only HTTP and FTP are enabled. The HTTP skin simulates a login page and logs requests and submitted credentials, while FTP logs login attempts and denies access. Port scanning, SSH, HTTPS, proxying, SMB, SNMP, LLMNR and all other optional services are disabled. Use invented test credentials such as username `hia-lab-only` and password `synthetic-lab-only` in future controlled tests. Neither protocol requires any of the Cowrie or ingestion credentials.

### Pre-start isolation and resource review

| Control | Configuration |
| --- | --- |
| Network | Dedicated `opencanary_lab` bridge, `internal: true`, IPv4 isolated gateway mode, masquerading and IPv6 disabled |
| DNS | `127.0.0.1` upstream DNS in the container namespace |
| Port publication | No host port bindings or host network mode |
| Privileges | Non-root from startup, `privileged: false`, all capabilities dropped, `no-new-privileges` |
| Filesystem | Read-only root and configuration, dedicated log volume, 8 MiB `/tmp` tmpfs with `noexec`, `nosuid`, `nodev` |
| Mounts | Only configuration and log volume, no Docker socket or device mounts |
| Lifecycle | Manual startup and shutdown, `restart: "no"` |
| RAM and swap | 256 MiB hard memory and memory-plus-swap limits |
| CPU and processes | 0.25 logical CPU, 64 processes/threads |
| Docker diagnostic output | Local logging driver, 3 files of 10 MiB each |

This network has no attachment to Cowrie, the ingestion collector or the backend. Internal networking and isolated gateway mode prevent external runtime routes. The configured upstream DNS and absence of remote event handlers further constrain external communication. Docker Desktop runs Linux containers inside a VM. No host network mode is needed for this isolated test environment. Thinkst recommends host networking for accurate network observations on Linux Docker hosts. With this bridge, event addresses describe internal laboratory peers, and Docker Desktop's VM-level bridge cannot be treated as a directly reachable Windows host interface. Use a trusted laboratory client attached only to `opencanary_lab` during the authorized runtime stage. Portscan depends on Linux packet-filtering rules and is disabled. See [OpenCanary Docker guidance](https://github.com/thinkst/opencanary/wiki/Using-Dockerised-OpenCanary) and [Docker gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes).

With the Phase 2 ingestion services and OpenCanary running together in a future stage, configured hard memory limits total 1,152 MiB and CPU limits total 1.5 logical CPUs, excluding the optional verification collector. The installed Docker Desktop engine reports about 1.86 GiB memory and two logical CPUs. Observe future idle and controlled-test resource usage before considering adjustments.

### Persistent event logging

The `PyLogger` file handler writes UTF-8 JSON events to `/var/tmp/opencanary.json` on the dedicated named volume. The image's `/var/tmp` directory is owned by root and has mode `1777`, verified in the downloaded filesystem. Docker initializes a new named volume with that directory's permissions so the non-root process can create and rotate its logs. The handler appends to the active file and rotates at 10 MiB, keeping three numbered backups (approximately 40 MiB total, subject to individual record size). Container recreation or stopping retains the volume. Actual mounted-volume writes and persistence require runtime verification.

Normal event records are one JSON object per line containing `node_id`, `logtype`, `logdata`, source and destination host/port fields, `utc_time`, `local_time` and `local_time_adjusted`. The expected numeric types include FTP login attempt `2000`, HTTP GET `3000`, HTTP login POST `3001` and HTTP redirect `3003`. OpenCanary also records internal status events, and its separate error path may produce diagnostic text. A future collector needs to account for these cases. Logs can contain submitted passwords in clear text. Keep them local and use synthetic values only. See the [release logger source](https://github.com/thinkst/opencanary/blob/v0.9.10/opencanary/logger.py).

### Validation before startup

Run from the repository root in PowerShell. These commands do not start the service.

```powershell
docker compose -f infrastructure/compose.yaml config --quiet
docker compose -f infrastructure/compose.yaml --profile opencanary --profile ingestion --profile verification config --quiet
docker buildx imagetools inspect thinkst/opencanary:0.9.10
docker compose -f infrastructure/compose.yaml --profile opencanary pull opencanary
$canaryImage = 'thinkst/opencanary:0.9.10@sha256:4e51338e3b6e349652b0604be656d9b8fc1cde2cd40409b2e956f1da3eb673a1'
docker image inspect $canaryImage --format '{{.Os}}/{{.Architecture}} {{json .Config}}'
docker compose -f infrastructure/compose.yaml --profile opencanary config
docker ps -a --filter label=com.docker.compose.service=opencanary
```

### Future startup and shutdown

When the next laboratory stage authorizes startup, target the service explicitly using the already verified image.

```powershell
docker compose -f infrastructure/compose.yaml --profile opencanary up -d --pull never --no-deps opencanary
docker compose -f infrastructure/compose.yaml --profile opencanary logs --tail 50 opencanary
$canaryId = docker compose -f infrastructure/compose.yaml --profile opencanary ps -q opencanary
docker inspect $canaryId
docker network inspect hia-cowrie-lab_opencanary_lab
docker stats --no-stream $canaryId
```

Verify only the expected network is attached, no host bindings exist, the non-root account and filesystem restrictions are in place, and HTTP and FTP listen only inside the lab. Future controlled client requests must demonstrate the expected event types, external connectivity denial and log persistence across recreation. Copy logs only when they exist, using the ignored local export directory.

```powershell
New-Item -ItemType Directory -Force infrastructure/opencanary/logs
docker compose -f infrastructure/compose.yaml --profile opencanary cp opencanary:/var/tmp/opencanary.json infrastructure/opencanary/logs/opencanary.json
Get-Content infrastructure/opencanary/logs/opencanary.json -Tail 20
```

Stop only OpenCanary, preserving the shared project and all volumes.

```powershell
docker compose -f infrastructure/compose.yaml --profile opencanary stop opencanary
docker compose -f infrastructure/compose.yaml --profile opencanary ps -a opencanary
```

For a later authorized container recreation, `docker compose -f infrastructure/compose.yaml --profile opencanary rm -f opencanary` removes the stopped service container while retaining its named volume. Keep the shared project volumes and existing ingestion secrets.

### Stage 3.1 validation results – 21 December 2026

| Check | Result |
| --- | --- |
| Baseline | Local main synchronized with origin/main at `24dea99` |
| Image | Stable 0.9.10 index and Linux amd64 manifest verified, digest-matched pull passed |
| Filesystem inspection | Packaged Twisted binaries, nobody/nogroup account, `/var/tmp` mode `1777`, and required HTTP templates confirmed in never-started inspection containers |
| Application configuration | Packaged configuration validator passed on the host, only HTTP and FTP enabled |
| JSON event format | Host-side packaged logger definitions emitted and rotated two synthetic JSON records with expected event types and fields using temporary files |
| Compose configuration | Default and all-profile configuration validation passed. Rendered Phase 2 service, network and volume definitions match the `24dea99` baseline; default startup still selects only Cowrie. OpenCanary's rendered isolation and resource controls passed. |
| Regression checks | Backend typecheck, all 56 tests and production build passed |
| Runtime | OpenCanary has not been started. Live service behavior, mounted-volume permissions, egress denial, persistence and resource measurements are deferred. |

The packaged `basicLogin` skin lacks `redirect.html`, which the release's root redirect attempts to read. The selected bundled `nasLogin` skin contains all required templates. The temporary filesystem inspection containers were removed without starting them. Final Docker inspection found no OpenCanary Compose container, project network or log volume. Stage 3.1 introduces no event forwarding configuration.

## Stage 3.2 OpenCanary runtime verification

### Test procedure

The runtime verifier uses the existing Docker Desktop Linux engine, the already downloaded pinned OpenCanary 0.9.10 image and the local Python standard library. Start OpenCanary using the [Stage 3.1 startup instructions](#future-startup-and-shutdown) if it is stopped. Leave the laboratory idle with no other clients attached to `hia-cowrie-lab_opencanary_lab`. Run from the repository root in PowerShell.

```powershell
docker compose -f infrastructure/compose.yaml --profile opencanary config --quiet
python infrastructure/opencanary/verify_runtime.py
```

[verify_runtime.py](opencanary/verify_runtime.py) runs [lab_client.py](opencanary/lab_client.py) inside temporary containers using the pinned image's existing Python interpreter. Each client attaches only to the OpenCanary network, uses UID/GID 65534, has a read-only filesystem, no capabilities, no-new-privileges, loopback upstream DNS, and limits of 64 MiB memory including swap, 0.25 CPU and 32 processes/threads. The client receives its script over stdin and has no volume or host filesystem mounts. No packages are installed. Each connection has a five-second timeout, and HTTP responses are limited to 64 KiB. The temporary containers are automatically removed, with an explicit cleanup check and fallback on failure.

Each test uses a unique synthetic marker in the HTTP user agent and login credentials. It performs the following requests before and after recreation.

| Request | Expected response | Event type |
| --- | --- | --- |
| HTTP `GET /` | 302 redirect to `/index.html` | 3003 |
| HTTP `GET /index.html` | 200 OK | 3000 |
| HTTP `POST /index.html` with synthetic login fields | 200 simulated login page | 3001 |
| FTP connect and one synthetic login attempt | 220 greeting, 530 login denial | 2000 |

The verifier compares the four new events in order to the actual client's IPv4 addresses and ephemeral TCP source ports, OpenCanary's destination address and the expected destination ports. It checks the node ID, HTTP paths and marker, synthetic login data, and all three timestamp fields against the UTC request window. Existing raw records are retained in order, including any rotated files.

After the first set of requests it recreates only the `opencanary` service with `--force-recreate --pull never --no-deps`. The original named log volume and network remain in place. It checks that the container ID changed, waits for both listeners, then verifies every pre-recreation record byte-for-byte in its original order. It expects three new `1001` events for the FTP service, HTTP service and startup completion, with valid timestamps and empty peer addresses. The second test set verifies both protocols still produce events after recreation.

Before and after recreation, the verifier checks the pinned image, runtime user, capabilities, no-new-privileges, exact mounts, internal isolated bridge, absence of host port publication, DNS and resource limits using Docker inspection. It also checks the actual PID 1 credentials, mounted configuration and kernel socket tables for exactly TCP 8080 and 2121, allowing Docker's root-owned embedded DNS listeners on loopback. The IPv4 route table has no default route, and a socket route-selection check to the reserved documentation address `192.0.2.1` must fail without transmitting application data. It samples `docker stats` and checks the service is running without an OOM kill. Finally it confirms the existing project container identities and states, named volumes and network identities remain the same apart from the recreated OpenCanary container. OpenCanary remains running.

### Scope and limitations

The test assumes a quiet, bounded laboratory and the pinned version's known startup messages and HTTP skin. It expects complete newline-delimited JSON records, reports invalid diagnostic lines as verification failures, and checks the active log plus three numbered backups. When all backups exist and the active log is within 64 KiB of its rotation limit, the verifier stops to avoid triggering eviction of existing records. Repeated runs add eight protocol events and three startup events each. It does not exercise sustained traffic, forced rotation, disk exhaustion, unexpected termination or external packet delivery. Resource measurements are idle snapshots following the bounded requests. Docker Desktop bridge addresses represent laboratory peers and the local route check establishes the selected isolation behavior within that namespace. FTP and HTTP test credentials are synthetic; the procedure does not transfer files or use any real accounts.

### Verification results – 22 December 2026

Manual testing established five initial records (three startup events, one HTTP redirect and one FTP denial), with 50.38 MiB RAM and 0.01% CPU reported. The automated verifier passed twice on the same laboratory volume.

| Verification | First run | Repeat run |
| --- | --- | --- |
| Initial records | 5 | 16 |
| HTTP/FTP events before recreation | 4/4 | 4/4 |
| Pre-recreation records retained byte-for-byte | 9/9 | 20/20 |
| Additional startup events | 3/3 | 3/3 |
| HTTP/FTP events after recreation | 4/4 | 4/4 |
| Final records | 16 | 27 |
| Container IDs | `c0732650cfe5` → `2dce261930d7` | `2dce261930d7` → `21cab1b2e8e0` |
| OpenCanary RAM before / after recreation | 58.68 / 46.68 MiB | 46.73 / 44.19 MiB |
| OpenCanary CPU before / after recreation | 0.01% / 0.01% | 0.01% / 0.02% |
| Temporary client peak RSS before / after recreation | 17.60 / 17.46 MiB | 17.71 / 17.29 MiB |

The final 27 records contain nine `1001` startup events, five `2000` FTP login attempts, four `3000` HTTP page requests, four `3001` HTTP login attempts and five `3003` HTTP redirects. Both clients in each run generated the expected source/destination addresses (`172.20.0.2` to `172.20.0.1`), exact socket ports and timestamp fields. Both runs verified non-root privileges, no published ports, the expected internal network and listener set, no external default route and route denial, and preservation of the original named volume. The service reported one process and remained within the 256 MiB / 0.25 CPU limits with no OOM kill. All four temporary client containers were removed. Other project containers, volumes and networks retained their identities and states, and configuration validation, backend typecheck, production build and all 56 backend tests passed. No resource adjustment was necessary.

## Stage 3.3 OpenCanary log collection

The `opencanary-verification` profile runs the previously pinned Fluent Bit 5.2.2 image as UID/GID 65532 with supplemental group 65534. It mounts `opencanary_logs` read-only at `/opencanary-logs` and tails `opencanary.json` without a parser. Each accepted source line is emitted as a `raw_event` string to local Docker logs, retaining its original content. The collector has no network, a read-only root filesystem, dropped capabilities and no-new-privileges. Its memory and CPU limits are 128 MiB and 0.25 CPU. `fluent_bit_opencanary_verify_state` holds its own SQLite offset and filesystem buffer, independent of both Cowrie state volumes.

The configuration uses 32 MB bounded output buffering, a 256 KiB maximum line buffer and `Skip_Long_Lines On`. Lines exceeding the buffer are skipped. Existing rotated archives are not backfilled by the active-file Tail path. Rotation while the collector is running follows the old file for 30 seconds and discovers the new active file. Docker's local stdout retention is limited to three 10 MiB files. The controlled verification assumes the complete active log and collector stdout history fit within these bounds. Buffer exhaustion, rotation during outages and abrupt failure need further delivery testing. Future ingestion must use a fresh independent checkpoint and an archive backfill strategy.

The proposed common collection architecture uses separate Fluent Bit inputs and isolated state for Cowrie and OpenCanary. Direct OpenCanary webhook forwarding was an earlier architectural possibility. File collection allows OpenCanary to remain solely on its isolated lab network and keeps its original lines at the existing collector boundary. Stage 3.4 will address forwarding and authenticated source attribution.

With OpenCanary running and its lab network idle, run from the repository root in PowerShell.

```powershell
docker compose -f infrastructure/compose.yaml --profile opencanary-verification config --quiet
docker compose -f infrastructure/compose.yaml --profile opencanary-verification up -d --pull never --no-deps fluent-bit-opencanary
python infrastructure/fluent-bit/verify_opencanary.py
docker compose -f infrastructure/compose.yaml --profile opencanary-verification stop fluent-bit-opencanary
```

The verifier expects a freshly started collector whose output history and checkpoint cover the full active file. It compares all current source lines with collector output, generates four synthetic HTTP/FTP events online and four while the collector is stopped, checks the committed byte offset, and checks complete output equality after restarting the same container. Keep the verification container and its state for repeat runs. A recreated collector or expired Docker log history requires a separate fresh verification state to compare the complete active file. The client scripts use only the isolated OpenCanary network and synthetic credentials.

On 22 December 2026, the collector matched 27 existing startup and protocol records and four online events. An initial verification run exposed a Windows SQLite handle cleanup issue after checking the 11,908-byte offset. The handle was closed explicitly, the temporary copy removed, and the verification rerun. The rerun matched 31 existing records, four online events and four offline events after a clean restart. The persisted checkpoint was 13,540 bytes and the final comparison matched 39/39 records in order with no extra records. Collector memory was 4.727 MiB and CPU 0.04%; OpenCanary used 44.35 MiB and 0.01% CPU.

The existing disposable Linux-volume fixture passed whitespace, field order, Unicode, timestamp and rotation checks, including one late write to the rotated file. A 300,016-byte line was skipped and the subsequent record was collected. The fixture uses the Cowrie Tail configuration, which was compared to the OpenCanary configuration and found identical apart from the tag and input path. Temporary fixture resources were removed. This demonstrates the shared Tail settings rather than an actual OpenCanary rotation.

## Stage 3.4 Dual-honeypot ingestion

The `dual-ingestion` profile adds a second HTTPS collector for OpenCanary. It uses the pinned Fluent Bit image, a read-only `opencanary_logs` mount, UID/GID 65532, supplementary groups 65534 and 999, dropped capabilities, no-new-privileges, a read-only root filesystem, 128 MiB memory including swap and 0.25 CPU. Its only network is the internal `ingestion_lab` bridge. Cowrie and OpenCanary remain on their own internal honeypot bridges. Each collector mounts its own source log and generated output credential read-only. Both use the public laboratory CA and verify the server certificate and hostname. No host ports are published.

The separate `fluent_bit_opencanary_ingest_state` volume holds the OpenCanary HTTPS collector's checkpoint and buffer. It is independent of the Cowrie ingestion and both verification state volumes. The optional [dual Compose override](compose.dual.yaml) changes the backend's source-registry bind to the generated dual registry. The base Compose file retains the Cowrie-only configuration. Neither collector trusts identity fields in the event payload. Authentication associates `cowrie-lab` with `cowrie` and `opencanary-lab` with `opencanary`.

Prepare the existing Cowrie credentials once if absent, then extend them. The second generator preserves the original Cowrie credentials and TLS files. It creates a distinct OpenCanary output file and a separate registry under the ignored `ingestion/secrets` directory. Its rerun verifies that those files agree. Keep those files private.

```powershell
# Run only if the existing secret directory is empty.
python infrastructure/ingestion/generate_secrets.py
python infrastructure/ingestion/generate_opencanary_credentials.py
docker compose -f infrastructure/compose.yaml --profile opencanary-verification stop fluent-bit-opencanary
docker compose -f infrastructure/compose.yaml --profile verification stop fluent-bit
docker compose -f infrastructure/compose.yaml --profile opencanary up -d --pull never cowrie opencanary
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion config --quiet
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion up -d --pull never --no-build --no-deps backend-ingestion fluent-bit-ingestion fluent-bit-opencanary-ingestion
```

The laboratory backend image must already have been built using the Stage 2.5 instructions. Switching the backend between the base and dual registry overrides recreates it and clears its process-local sink. Do not delete the named volumes. Stop the collectors before the backend and honeypots.

```powershell
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion stop fluent-bit-ingestion fluent-bit-opencanary-ingestion
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion stop backend-ingestion
docker compose -f infrastructure/compose.yaml --profile opencanary stop cowrie opencanary
```

### Controlled verification – 22 December 2026

The OpenCanary collector's fresh ingestion checkpoint replayed 39/39 active records with exact fingerprints and trusted OpenCanary attribution. The earlier Cowrie ingestion checkpoint had already advanced while its process-local backend receipts were lost. A temporary collector with a separate anonymous state volume replayed 26/26 existing Cowrie records without modifying that checkpoint, and was removed afterward. Cowrie's first new request caused its normal daily rotation. Its 26 earlier records remained in the dated archive and the collector discovered the new active file.

With both collectors running, controlled requests verified two new Cowrie and four new OpenCanary event fingerprints. Stopping each collector in turn confirmed the other source continued delivering events, and the stopped collector recovered its offline records on restart. Pausing the backend caused the OpenCanary collector to report a retry, followed by successful delivery of four exact records after unpausing. The controlled comparison found 34 Cowrie and 55 OpenCanary receipts with expected trusted attribution and timestamps. A further synthetic payload containing spoofed Cowrie identity fields was accepted using OpenCanary credentials and appeared with the OpenCanary identity and its original fingerprint. An incorrect OpenCanary token returned 401.

Trusted HTTPS succeeded. Untrusted CA and incorrect hostname were rejected by the HTTPS client and disposable Fluent Bit probes. The backend report rejected a non-loopback request. Network inspection confirmed the backend and two ingestion collectors on the ingestion network, and the honeypots on their distinct networks, with no published ports. The temporary probes and replay collector were removed. Backend typecheck, build and 56 tests passed. The collectors and backend were observed at 4.832 MiB / 0.03% CPU for Cowrie Fluent Bit, 5.383 MiB / 0.04% for OpenCanary Fluent Bit, and 68.68 MiB / 0.00% for the backend. Cowrie used 50.13 MiB / 0.00% and OpenCanary 44.24 MiB / 0.01%. Measurements are idle snapshots.

The original synthetic certificate passed the configured Node and Fluent Bit checks but Python 3.13 strict validation rejected it because it lacked an Authority Key Identifier. The subsequent corrected TLS chain and verification procedure are documented below.

The laboratory sink retains at most 256 events and 8 MiB in process memory. Restarting the backend loses its receipts while collector offsets remain advanced. Controlled replay requires separate disposable state and careful accounting to avoid duplicate receipts. The collectors skip oversized source lines and do not backfill archived logs automatically. Queues are bounded and retry exhaustion, partial batch failure, outages and rotation may cause loss or duplicates. These tests do not establish durable or exactly-once delivery. Direct OpenCanary webhook forwarding remains an earlier alternative; the shared Fluent Bit approach keeps honeypots off the ingestion network and preserves raw source lines.

### Strict TLS certificate correction

The corrected CA and server certificate have Subject Key Identifier and Authority Key Identifier extensions. The CA has critical CA basic constraints and certificate-signing and CRL-signing key usage. The server has critical non-CA basic constraints and digital-signature and key-encipherment usage, server-auth extended key usage, and DNS SAN `backend-ingestion`. The generator creates a new CA because the original CA private key was discarded. The new private key remains in the ignored TLS directory and the CA private key is discarded.

For an existing installation with the earlier TLS files, generate the replacement chain once without changing source credentials. The command creates `secrets/tls-v2` and refuses to overwrite an existing replacement directory. Stop the two collectors before recreating the backend, then recreate both collectors so their CA file mounts are updated. Existing source registry files, tokens, event logs and named state volumes remain in place. Backend recreation clears the process-local laboratory receipts. Offsets persist, so historical replay requires separate disposable state as described above.

```powershell
python infrastructure/ingestion/generate_secrets.py --tls-only
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion stop fluent-bit-ingestion fluent-bit-opencanary-ingestion
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion up -d --pull never --no-build --no-deps backend-ingestion
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion up -d --pull never --no-build --no-deps fluent-bit-ingestion fluent-bit-opencanary-ingestion
python infrastructure/ingestion/verify_python_tls.py
```

The Python verifier uses the existing Cowrie image as a temporary non-root client attached only to the ingestion network. It explicitly enables strict X.509 checks, verifies the trusted health endpoint, and confirms that an untrusted CA and incorrect hostname are rejected. It does not attach either honeypot to the backend network. The old TLS files remain in the ignored secrets directory for controlled recovery. The `--tls-only` option is a one-time migration to `tls-v2`, and certificate renewal follows the [setup guide](../docs/setup.md#renew-the-certificate).

On 22 December 2026, offline inspection confirmed the certificate signatures, server private-key match and all listed extensions. Python 3.13.5 strict verification passed the trusted HTTPS request and rejected both negative cases. Node.js and disposable Fluent Bit probes also rejected an untrusted CA and hostname mismatch. With the corrected chain, both real collectors delivered two new Cowrie and four new OpenCanary records with exact fingerprints and authenticated attribution. The four credential and registry files matched their pre-rotation fingerprints, and all named volumes remained present. Backend typecheck, build and all 56 tests passed. The old backend report could not be read with the new CA immediately before recreation, so its final receipt count was not independently captured at rotation time.

## Stage 4.1 — RabbitMQ infrastructure

The optional `messaging` profile runs RabbitMQ 4.4.2 pinned to its image digest. The 4.4 series is community-supported through July 2027 according to [RabbitMQ release information](https://www.rabbitmq.com/release-information). Only the broker is initially attached to the internal, isolated `messaging_lab` network. No AMQP, management or metrics ports are published; plugins are disabled. The existing ingestion sink is unchanged at this stage.

The `hia` virtual host has separate generated `hia-app` and `hia-verify` users with no administrative tags. The application is restricted to `hia.raw` resources and cannot consume from application queues; the verification user is restricted to uniquely named `hia.verify.*` resources. Definitions contain salted password hashes; the separate password files and definitions are ignored by Git. Protect the entire secrets directory and back it up securely alongside the persistent broker data. Re-running the generator refuses to replace existing files. Permissions and identities are imported at broker startup; editing credentials requires coordinated rotation and corresponding definitions updates, not regeneration of existing ingestion credentials.

The `rabbitmq_data` named volume retains broker state. The service runs as UID/GID 999 with a read-only root, dropped capabilities, no-new-privileges, 384 MiB memory including swap, 0.5 CPU, two Erlang schedulers, a 60% memory watermark, and a 100 MB disk-free alarm. The health check requires the AMQP listener, not just an Erlang node. These limits are laboratory settings, not a production sizing guarantee.

From the repository root, after existing Phase 3 services are running:

```powershell
# Once only; does not replace existing secrets.
python infrastructure/rabbitmq/generate_secrets.py
npm.cmd --prefix backend ci
docker compose -f infrastructure/compose.yaml --profile messaging config --quiet
docker compose -f infrastructure/compose.yaml --profile ingestion build backend-ingestion
docker compose -f infrastructure/compose.yaml --profile messaging up -d --no-deps --wait rabbitmq
python infrastructure/rabbitmq/verify_runtime.py
```

The verifier uses an isolated temporary client, authenticates both correctly and incorrectly, checks a forbidden resource, publishes a persistent confirmed message to a uniquely named durable test queue, restarts the broker, and checks and removes that message and its temporary queue and exchange. It requires the built `hia-backend:phase-4` image and installed backend dependencies. A failed verification prints the synthetic resource identifier for diagnosis; do not remove unrelated queues. For recovery, retain both `rabbitmq_data` and the secret files and start the service again. Never use `down -v` or remove existing volumes. Stop only the broker with:

```powershell
docker compose -f infrastructure/compose.yaml --profile messaging stop rabbitmq
```

Stage 4.1 runtime verification: the broker became healthy, accepted the application identity and rejected an incorrect password and an out-of-scope declaration. A confirmed persistent test message survived a controlled restart and was recovered. Network inspection showed only RabbitMQ on the messaging network and no host port bindings; connection probes from the existing Cowrie, OpenCanary and ingestion networks failed. Fresh controlled source events reached the existing temporary sink with matching fingerprints and attribution. One initial baseline check encountered Cowrie's normal date-based log rotation; a subsequent check passed. A snapshot showed RabbitMQ at 103.6 MiB and 0.23% CPU; resource use varies. The pre-existing 56 backend tests, type check and build passed. These checks do not demonstrate production availability or delivery guarantees.

## Stage 4.2 — messaging publisher

The optional publisher reads `RABBITMQ_HOST`, `RABBITMQ_USER`, `RABBITMQ_VHOST` and `RABBITMQ_PASSWORD_FILE` together; `RABBITMQ_PORT` defaults to 5672. Its credential file must be readable by the backend and must never be logged. These settings establish a separate broker connection but do not switch the ingestion sink until Stage 4.3. Connections use plaintext AMQP only within the isolated laboratory bridge; this is not an internet or multi-host transport design.

The durable direct exchange `hia.raw.exchange` routes key `raw` to the durable classic queue `hia.raw.events`. The queue limits message bodies to 64 MiB in total and uses `reject-publish` overflow rather than evicting older accepted messages. Disk and memory alarms can also suspend publishing. The application identity can declare and bind this topology but cannot consume its queue.

Each message body is UTF-8 JSON with `version: 1`, a newly generated UUID `eventId`, authenticated `sourceId` and `sourceType`, server `receivedAt` ISO timestamp and the original `rawEvent` string. The AMQP message ID equals `eventId`; messages are persistent and marked mandatory. Success requires a positive publisher confirm and no mandatory return. Confirm waits time out after five seconds; there are at most 32 outstanding publishes, and new work is rejected while the socket is backpressured. Lost connections are retried every two seconds. No event data or broker errors are logged by this component.

This is at-least-once-oriented publication, not exactly-once processing: a lost confirmation can leave a message in the queue even though the caller sees a failure. Replaying a request creates new UUIDs, so the UUID identifies an individual publication attempt, not a stable idempotency key across retries. Future processing needs a separately designed provenance-based deduplication strategy and must not treat payload similarity alone as identity.

The publisher has focused automated tests for confirms, returns, negative acknowledgments, timeouts, backpressure, bounds and reconnection. A real-broker test declared the empty application topology using the application identity and used the restricted verification identity to publish and retrieve a persistent synthetic envelope from a temporary queue. It did not consume application events.

## Stage 4.3 — durable ingestion sink

The runtime now uses RabbitMQ for ingestion and has no in-memory fallback or laboratory fingerprint endpoint. The old Stage 2.5 and 3.4 operating descriptions above document historical verification; use the Phase 4 commands below for the current deployment. The source registry, HTTPS credentials, certificates, honeypot log volumes and Fluent Bit offsets remain independent of RabbitMQ.

The base Compose service now requires the generated RabbitMQ application password and joins `messaging_lab` in addition to `ingestion_lab`. Only the backend and RabbitMQ join that bridge. For a fresh installation generate the RabbitMQ secrets once with `generate_secrets.py`; the generator now includes a dedicated `hia-inspect` identity with read permission only on `hia.raw.events`. An installation created using the earlier Stage 4.1 generator can add this identity once using `generate_inspector.py`, followed by recreating only RabbitMQ to mount the updated definitions file. Neither command replaces existing credentials. The inspector can read application events, so protect its password and grant it only to authorized laboratory verification clients. After generating the original ingestion credentials, run `python infrastructure/ingestion/migrate_collector_timeouts.py`: it creates separate `*-v4.conf` files with a 75-second response timeout, unlimited retries and the same credentials, without replacing the original files. For an existing dual pipeline, create both files, stop both collectors, deploy the backend, then recreate the collectors against their existing state volumes.

```powershell
python infrastructure/ingestion/migrate_collector_timeouts.py
docker compose -f infrastructure/compose.yaml --profile messaging up -d --wait rabbitmq
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion --profile messaging build backend-ingestion
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion --profile messaging up -d --no-deps backend-ingestion fluent-bit-ingestion fluent-bit-opencanary-ingestion
python infrastructure/rabbitmq/verify_sink.py
```

Starting the honeypots and preparing existing TLS and collector credentials are described in the earlier laboratory instructions. When upgrading a running laboratory, stop both ingestion collectors before recreating the backend, then restart them with their existing state. Backend recreation discards the old in-memory sink; its already-accepted records are not retroactively copied into RabbitMQ. Do not reset the retained offsets or delete volumes.

The verifier sends a uniquely marked synthetic event through authenticated HTTPS, checks rejection of bad credentials and malformed input, and compares its raw-event fingerprint and trusted attribution against the durable queue. It leaves the synthetic event in the application queue. Its bounded inspector takes at most 64 unacknowledged messages and closes the channel to requeue them; run only with no application consumer, and treat reaching the bound as a failed inspection. Requeueing can affect delivery order and redelivery flags. The former `verify_pipeline.py` laboratory-report verifier is retired.

For an orderly shutdown, stop the collectors first, then the backend and broker. Stop the honeypots separately if desired. These commands retain all named volumes:

```powershell
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion stop fluent-bit-ingestion fluent-bit-opencanary-ingestion
docker compose -f infrastructure/compose.yaml -f infrastructure/compose.dual.yaml --profile ingestion --profile dual-ingestion stop backend-ingestion
docker compose -f infrastructure/compose.yaml --profile messaging stop rabbitmq
docker compose -f infrastructure/compose.yaml --profile opencanary stop cowrie opencanary
```

To recover, retain the same broker volume and secrets, start RabbitMQ and wait for health, start the backend, then start the collectors with their original state volumes. A broker disk or memory alarm must be resolved by restoring capacity; do not purge the queue, reset offsets or delete volumes as a shortcut. Existing pre-Phase-4 in-memory receipts cannot be recovered from the broker.

The endpoint returns HTTP 200 only after each valid record has a positive, routable publisher confirmation. Up to two requests run concurrently, each with at most 16 in-flight publishes; the publisher's existing 32-pending limit still applies. A 60-second request deadline, five-second confirm timeout, and 75-second collector response timeout leave a bounded response margin. No new publishes start after an observed disconnect or deadline, but already submitted publications can still succeed. Invalid records remain listed in `rejected`; unconfirmed records are listed as failed in a 503. Fluent Bit retries the entire batch, so already confirmed entries can be duplicated. Do not infer that a failed request published nothing.

## Stage 4.4 — recovery and capacity

Run `python infrastructure/rabbitmq/verify_recovery.py` only in an idle, controlled lab with no production consumers. It pauses the broker, checks that an authenticated unconfirmed request gets 503, generates a harmless Cowrie connection and synthetic OpenCanary HTTP/FTP activity, checks that both collectors report retry, unpauses the broker, and matches the six new raw-event fingerprints in the queue. It then restarts RabbitMQ and matches the same persistent envelopes again. The script always attempts to unpause the broker on failure. It uses only temporary clients and requeues inspected messages; it intentionally leaves application events intact.

A live run passed all of those checks. A separate temporary queue with a 32-byte cap confirmed that `reject-publish` produced a negative publisher confirmation for an overflow and retained the first message. The production queue uses a 64 MiB byte cap with the same overflow policy. This bounds broker queue payloads, not total broker disk use; RabbitMQ memory and disk alarms can block publishers sooner. When the queue or broker cannot accept records, the backend responds 503 for unconfirmed records. An in-flight request may have reached the broker despite timeout or connection loss, and a partially successful batch is retried as a whole: both can produce duplicates. Publication UUIDs identify attempts and cannot by themselves deduplicate retries.

The Fluent Bit HTTP outputs retain filesystem buffers up to 32 MiB per collector and retry a failed chunk without a limit; their response timeout is 75 seconds. Until Stage 11.1 they stopped after 10 retries, which lost events in outages of about 30 seconds. In a prolonged outage a full output buffer still discards its oldest queued chunks. Oversized log lines are skipped and log rotation can outpace collection. Fluent Bit's chunk size is a soft bound; an exceptional serialized request exceeding the backend's 8 MiB limit receives 413, which the pinned HTTP output does not retry. The project owner accepted this unresolved loss risk for the isolated, low-volume MVP; see the [risk assessment and deferred follow-up](stage-4.1-progress.md#isolated-mvp-risk-assessment). The tested recovery is not a guarantee of lossless delivery during sustained outages or exhaustion. Monitor collector errors, buffer growth, disk capacity and broker alarms; do not reset offsets as a recovery shortcut.

`python infrastructure/rabbitmq/verify_large_batch.py` creates an isolated temporary HTTPS test server, a disposable RabbitMQ topology, synthetic credentials and a real Fluent Bit collector. It tests 900 direct HTTPS records and 1,800 Fluent Bit records without consuming application events, injects a synthetic 503 and verifies exact raw-event preservation in the temporary queue. `--network-failure` tests a connection reset. `--stress-size` tests a source larger than 8 MiB with heavily escaped records. Observed 900-record requests completed in 487–736 ms; Fluent Bit delivered the 1,800-record chunk and retried both failure types. The size-stress run split the larger source into five HTTP requests, the largest 4,131,828 bytes, and preserved all test events. This does not establish a hard maximum for every future Fluent Bit chunk. Only the temporary queue is removed after success. If a test fails, its synthetic queue name is reported for inspection; do not delete unrelated queues.

Future consumers must use manual acknowledgments only after durable processing, bound their prefetch and retries, and route poison messages to a deliberately configured dead-letter or quarantine path without silently discarding them. They need a documented stable provenance/idempotency design; payload similarity is not a safe deduplication key. No processing consumer or dead-letter topology is implemented in this phase.

## Stage 4.5 — live dual-honeypot verification

With both honeypots, both ingestion collectors, the Phase 4 backend and RabbitMQ running, use `python infrastructure/rabbitmq/verify_e2e.py` in an otherwise idle laboratory. The verifier records source-log positions, opens one harmless Cowrie SSH connection, performs synthetic OpenCanary HTTP and FTP interactions, and matches SHA-256 fingerprints of the two Cowrie and four OpenCanary source lines to queued envelopes with the expected authenticated source IDs and types. It verifies persistent messages before and after a controlled RabbitMQ restart, with manual delivery acknowledgments withheld so inspected messages return to the queue. It compares container identities and named-volume mounts before and after. It leaves generated events in the application queue and requires no production consumer; its inspector's 64-message bound applies.

A live run matched all six fresh source lines before and after restart. The separate live HTTPS verifier rejected bad credentials and malformed data; strict TLS accepted the trusted CA and rejected an untrusted CA and wrong hostname. Inspection showed only the backend and broker on the internal messaging bridge. Temporary TCP probes from each honeypot and ingestion bridge could not connect to RabbitMQ; all six running services had empty host port bindings and no OOM-killed flag. A 60-second diagnostic window contained no error-level lines. At one snapshot RabbitMQ used 96.32 MiB and 0.52% CPU; the six containers totaled approximately 276 MiB and 1.52% CPU. These are point-in-time measurements.

## Stage 5.1 — PostgreSQL infrastructure

The opt-in `database` profile runs the [official PostgreSQL 17.12 Alpine image](https://hub.docker.com/_/postgres) pinned by version and OCI digest. PostgreSQL 17 remains [supported upstream](https://www.postgresql.org/support/versioning/). The dedicated `postgres_data` named volume persists the database. The service runs as UID/GID 70 with a read-only root filesystem, no capabilities, no privilege escalation, a 256 MiB memory limit, 0.5 CPU, 96-process limit and 32 MiB shared buffers. It publishes no host port and joins only the internal `database_lab` bridge, which has isolated gateway mode and no masquerading. No existing backend, honeypot or collector is attached; future authorized backend integration must explicitly join this network.

Generate the local credential once, then start only PostgreSQL from the repository root:

```powershell
python infrastructure/postgres/generate_secrets.py
docker compose -f infrastructure/compose.yaml --profile database config --quiet
docker compose -f infrastructure/compose.yaml --profile database up -d --no-deps postgres
docker compose -f infrastructure/compose.yaml --profile database ps postgres
```

The generator refuses to overwrite a nonempty secret directory. The generated password is stored in the ignored `infrastructure/postgres/secrets/password` file, mounted read-only only into PostgreSQL; preserve it together with the database volume and never commit or publish it. The initial `hia_admin` role is a PostgreSQL superuser for database administration, not a future least-privilege application account. TCP requires SCRAM password authentication. Local Unix-socket authentication is trusted for initialization and administration within the database container; Docker/container access is therefore privileged. Database network traffic is not TLS encrypted and relies on the isolated laboratory boundary.

The image uses its password file and initialization settings only when initializing an empty volume. Changing or regenerating the file does not rotate an existing database password; retain the existing credential and use an explicit PostgreSQL password change procedure if rotation is needed. Do not remove volumes or run `compose down -v` during ordinary operation. This stage adds no application schemas, migrations, backend client or consumer.

Focused validation on 22 December 2026 passed combined Compose configuration, healthy startup, authenticated TCP access from a disposable client on `database_lab`, invalid-password rejection, isolated network membership, and absence of published ports. A synthetic table record survived a controlled PostgreSQL restart and the table was removed. The six existing services remained running. A point-in-time `docker stats` snapshot showed PostgreSQL at 13.24 MiB and 0.02% CPU, and all seven containers at approximately 385.4 MiB; these idle figures are not peak capacity guarantees.

## Stage 5.2 ? database connection and raw events

The ingestion backend joins the isolated `database_lab` network and uses `hia_app`, a login without administrative or schema privileges. It has only `CONNECT` on `hia`, `USAGE` on schema `hia`, and `SELECT` and `INSERT` on `hia.raw_events`. The database administrator is used only by the separate, operator-invoked migration container, never mounted in the application. The pool defaults to three connections (maximum configurable limit five), with a five-second connection timeout. The pool opens connections lazily and closes during shutdown. Health remains independent of database readiness.

Generate the application password once; the generator refuses to overwrite it or the administrative password. Keep both ignored local files and existing volumes intact. From the repository root:

```powershell
python infrastructure/postgres/generate_app_secret.py
python infrastructure/postgres/generate_web_secret.py  # Since Stage 10.1, for the web API role
docker compose -f infrastructure/compose.yaml --profile database-tools build database-migrate
docker compose -f infrastructure/compose.yaml --profile database-tools run --rm --no-deps database-migrate
```

PostgreSQL must already be healthy. The migration is transactional, takes an advisory lock, records version 1, and is safe to repeat. It creates the application role only if absent and does not rotate existing credentials; if the file and existing role diverge, recover or explicitly rotate the credential administratively. Subsequent migrations should add a new numbered version; never edit an already applied migration.

`hia.raw_events` stores the publication UUID as primary key, authenticated source ID, honeypot type, receipt time, envelope version, original `rawEvent` and insertion time. The raw event is a JSONB **string**, preserving the original event text, including field order and whitespace. Indexes cover source ID, receipt time and insertion time. A repeated UUID with the same envelope is idempotent; a different envelope with that UUID raises an error. Distinct UUIDs remain distinct even if event contents match. JSONB string storage preserves the contract's decoded string, not the original RabbitMQ envelope's byte encoding.

The repository is available for future integration; no queue consumer is started. To run focused verification after building, with the existing application secrets in place:

```powershell
docker compose -f infrastructure/compose.yaml --profile ingestion run --rm --no-deps --entrypoint node backend-ingestion dist/modules/database/verify.js
```

Verification uses the application role and rolls back synthetic rows. Configuration uses `DATABASE_HOST`, `DATABASE_NAME`, `DATABASE_USER`, `DATABASE_PASSWORD_FILE`, optional `DATABASE_PORT` (5432) and `DATABASE_POOL_MAX` (3, maximum 5). Keep password files outside Git. Compose configuration can be checked with `docker compose -f infrastructure/compose.yaml --profile database --profile database-tools --profile ingestion config --quiet`.

## Stage 5.3 ? RabbitMQ consumer and persistent storage

With PostgreSQL migrated and RabbitMQ running, prepare the dedicated consumer identity once. The generator refuses to overwrite existing identities or credentials. The import applies only the new identity and its permissions to the running broker; the generated definitions also preserve it on broker recreation. Existing publisher permissions remain unchanged. Run from the repository root:

```powershell
python infrastructure/rabbitmq/generate_consumer.py
python infrastructure/rabbitmq/import_consumer.py
docker compose -f infrastructure/compose.yaml --profile worker-verification build worker-verification
docker compose -f infrastructure/compose.yaml --profile worker-verification run --rm --no-deps worker-verification
```

The verifier uses the existing `hia-verify` identity and a uniquely named synthetic queue and exchange. It verifies a refused PostgreSQL connection and recovery, committed inserts, exact raw text, duplicate and distinct UUIDs, invalid messages and conflict retention. It removes only its own test queue and leaves two `stage53-synthetic` records in the database. The exchange is auto-deleted. It does not consume the application queue.

After verifying the synthetic path, start only the worker:

```powershell
docker compose -f infrastructure/compose.yaml --profile worker up -d --no-deps --no-build raw-event-worker
docker compose -f infrastructure/compose.yaml logs --tail 20 raw-event-worker
```

The worker connects to the internal database and messaging networks only. It reads the dedicated application database and consumer password files; neither administrator credential nor publisher credential is mounted. `hia-consumer` has no configure or write permissions and can read only `hia.raw.events`. Worker environment variables are `DATABASE_HOST`, `DATABASE_NAME`, `DATABASE_USER` (`hia_app`), `DATABASE_PASSWORD_FILE`, optional `DATABASE_PORT` and `DATABASE_POOL_MAX`, plus `RABBITMQ_HOST`, `RABBITMQ_USER` (`hia-consumer`), `RABBITMQ_VHOST`, `RABBITMQ_PASSWORD_FILE` and optional `RABBITMQ_PORT`. Stop with `docker compose -f infrastructure/compose.yaml stop raw-event-worker`; unacknowledged work returns to the broker.

The worker holds one unacknowledged message, acknowledges only after the repository commits, retries temporary persistence failures with bounded 5?30 second backoff, and reconnects after broker failures. Invalid or conflicting messages are moved to a [restricted quarantine table](../docs/event-ingestion.md#message-quarantine) and consumption continues. See the [consumer contract](../docs/event-ingestion.md#raw-event-consumer-stage-53) for delivery limitations.

Stage 5.3 verification observed 48 queued application events before startup; afterward PostgreSQL contained 17 Cowrie and 31 OpenCanary events and the queue had zero ready or unacknowledged messages with one consumer. The separate test left two labeled synthetic rows. Worker usage at the measurement was 20.7 MiB of its 128 MiB limit and 0.00% CPU. This is a focused queue-to-storage check, not the full Stage 5.4 regression.

## Stage 5.4 - PostgreSQL integration validation and phase review

On 22 December 2026 two bounded dual-honeypot validation runs each matched 2/2 fresh Cowrie and 4/4 fresh OpenCanary source lines to PostgreSQL by exact UTF-8 bytes, authenticated source ID and type, receipt time after the start, and insertion time after receipt. The second run additionally checked Cowrie source timestamps; OpenCanary source timestamps were checked in both runs. The verifier reads existing source logs and compares bytes inside PostgreSQL without printing event payloads. These 12 source records are controlled laboratory interactions, not operational statistics; the two earlier `stage53-synthetic` rows are also test data. No pipeline component attaches a permanent test label, so exclude controlled time windows and synthetic source IDs when reporting operational counts. This check establishes delivery for those records only, not complete capture.

Run `python infrastructure/postgres/verify_pipeline.py` with the existing services running; it creates new harmless test interactions and reads logs without resetting collector offsets, credentials or volumes. It requires the pinned laboratory images and existing restricted network setup. It preserves all records; avoid concurrent honeypot interactions so source-event counts remain attributable. Previous Stage 5.2 migration/role checks and Stage 5.3 isolated outage, redelivery and poison-message tests remain the evidence for those behaviors.

`GET /health` on the API is process liveness and remains independent of storage. `GET /ready` checks the configured database through the application role, returning 503 when absent or unavailable; it does not gate ingestion, which continues to publish to RabbitMQ during database outages. The worker exposes `/health` and `/ready` on container loopback port 3001 only, with no published port. Worker readiness requires a successful database query and consumer state `ready`; `connecting`, `backoff` and `stopped` return 503. Inspect it with `docker compose -f infrastructure/compose.yaml exec -T raw-event-worker node -e "require('http').get('http://127.0.0.1:3001/ready',r=>r.pipe(process.stdout))"`. Docker health uses that readiness endpoint. A healthy process can be unready. The output includes the number of quarantined messages, which need operator review.

Phase 5 review: migration runs with the separate administrative identity; the application DB role has only table insert/select and schema usage. The worker broker identity has only application-queue read permission, publisher permissions are unchanged, and secrets are mounted as files. RabbitMQ confirms, database commits before acknowledgment, and publication UUID uniqueness protect redelivery; different publication UUIDs may still represent duplicates. At that phase one poison message blocked later events; the worker now [quarantines it](../docs/event-ingestion.md#message-quarantine). Readiness probes are point-in-time observations, not end-to-end delivery or ongoing database guarantees.

Outstanding SRS requirements include collection-gap reporting and the full sustained performance acceptance test. Buffers, retries, queue capacity, source-log retention and collector state are finite; failures or rotation can lose data. Fluent Bit treats a request larger than 8 MiB that receives HTTP 413 as non-retryable, an accepted Phase 4 MVP risk. These limits, ambiguous publication outcomes, and cross-publication duplicates mean neither exactly-once delivery nor complete capture is established. Sustained load and service outages were tested later; see the [final validation](../docs/validation.md).
