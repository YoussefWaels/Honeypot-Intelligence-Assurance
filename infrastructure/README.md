# Cowrie laboratory – Phase 2, Stages 2.1 and 2.2

This configuration prepares one Cowrie SSH honeypot on Docker Desktop for local laboratory use. The honeypot uses the simulated Linux shell and filesystem, with JSON audit events retained in Docker volumes. Run the PowerShell commands below from the repository root. Stage 2.1 covers configuration and pre-start validation. [Stage 2.2](#stage-22-runtime-and-event-verification) covers the repeatable SSH authentication and log persistence test.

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

The two files in `cowrie/` are mounted individually and read-only into the image's existing `etc` directory. [cowrie.cfg](cowrie/cowrie.cfg) overrides the bundled defaults, and [userdb.lab.txt](cowrie/userdb.lab.txt) supplies the fake login `root` with password `hia-cowrie-lab-only`. This is a public, synthetic test value for the emulated shell. Use only invented credentials and benign commands during laboratory sessions. The application runs as the image's dedicated UID/GID, independently of the fake shell login. See the [Cowrie configuration and installation guide](https://docs.cowrie.org/en/stable/INSTALL.html).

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
