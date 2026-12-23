# Setup guide

How to install, start, stop and maintain the whole laboratory: Cowrie and OpenCanary, collection, database and website. All commands are for PowerShell in the repository folder. The [infrastructure guide](../infrastructure/README.md) explains each part.

## Requirements

- Windows 10 or 11 with Docker Desktop running Linux containers. It was tested with 8 GB of memory, of which Docker had 2 GB and 2 CPUs.
- Git, and Python 3.11 or later.
- About 5 GB of free disk space, and internet access for the first installation.

Node.js 24 is needed only for [development](../README.md#available-commands).

**Linux.** The services are Linux containers, but the installation was not tested on a native Linux host. There, the scripts that create the secrets write as user IDs 999 and 70, so the `secrets` folders need matching ownership first.

## Before every session

Compose needs to know the two configuration files. Run this once in each new terminal:

```powershell
$env:COMPOSE_FILE = "infrastructure/compose.yaml;infrastructure/compose.dual.yaml"
```

## Install

Only once. To move an existing laboratory to this computer, build the images as below and then [restore a backup](backup.md#restore) instead of creating new secrets.

**1. Get the images.** This takes several minutes.

```powershell
docker compose pull postgres rabbitmq cowrie opencanary fluent-bit-ingestion
docker compose build raw-event-worker web-api
```

**2. Create the secrets.** Each script creates new random passwords or certificates and refuses to replace existing ones. Git ignores them. Never share or commit them.

```powershell
python infrastructure/postgres/generate_secrets.py
python infrastructure/postgres/generate_app_secret.py
python infrastructure/postgres/generate_web_secret.py
python infrastructure/rabbitmq/generate_secrets.py
python infrastructure/rabbitmq/generate_consumer.py
python infrastructure/ingestion/generate_secrets.py
python infrastructure/ingestion/generate_opencanary_credentials.py
python infrastructure/ingestion/migrate_collector_timeouts.py
```

**3. Prepare the database** and register the two honeypots.

```powershell
docker compose up -d --no-deps --wait postgres rabbitmq
docker compose run --rm --no-deps database-migrate
docker compose run --rm --no-deps --entrypoint node raw-event-worker dist/modules/assurance/cli.js register-lab
```

**4. Create your user.** It asks for a password of at least 12 characters, twice. There is no default account.

```powershell
docker compose run --rm --no-deps web-user create <user-name>
```

**5.** [Start](#start) the laboratory.

## Start

Also after a restart of the computer, because nothing starts by itself. Start Docker Desktop first.

```powershell
docker compose up -d --no-deps --wait postgres rabbitmq
docker compose up -d --no-deps --wait backend-ingestion raw-event-worker web-api cowrie opencanary
docker compose up -d --no-deps --wait fluent-bit-ingestion fluent-bit-opencanary-ingestion
```

Open <http://127.0.0.1:3100> and sign in. The website is reachable only from this computer.

If honeypots were [added on the website](honeypot-management.md), start them too. It leaves out those that were stopped there:

```powershell
python infrastructure/honeypots/manage.py up
```

To carry out what is requested on the website, such as assessments and starting or stopping honeypots, leave the runner open in a second terminal:

```powershell
python infrastructure/assurance/assess.py --watch
```

## Check that it works

```powershell
docker compose --profile "*" ps
python infrastructure/assurance/assess.py cowrie-lab
python infrastructure/assurance/assess.py opencanary-lab
```

Nine services are running, and two more for each added honeypot. Each assessment takes about half a minute, sends one labelled test event through the whole pipeline, and should end with 15 passed checks.

## Stop

```powershell
python infrastructure/honeypots/manage.py stop
docker compose --profile "*" stop
```

The first command stops the honeypots that were added on the website.

All data is kept. Never add `-v` to a Compose command, because it deletes the volumes with all data. Never add `--remove-orphans` either: it deletes the containers of added honeypots.

## Update

Create a [backup](backup.md#create), get the new code, then:

```powershell
docker compose build raw-event-worker web-api
docker compose up -d --no-deps --wait postgres rabbitmq
docker compose run --rm --no-deps database-migrate
```

Then run the [start](#start) commands. They replace only the containers whose image or configuration changed.

## Renew the certificate

The collectors send events over HTTPS with a laboratory certificate that is valid for **30 days**. After that, new events wait in the honeypots' logs and the collectors' 32 MB buffers, and nothing new is stored. To see the expiry date:

```powershell
docker compose exec -T backend-ingestion node -e "console.log(new (require('crypto').X509Certificate)(require('fs').readFileSync('/run/ingestion/server.pem')).validTo)"
```

To renew it, keep the old folder under another name, create a new certificate, and recreate the three containers that use it. Passwords, reading positions and data stay the same.

```powershell
Rename-Item infrastructure/ingestion/secrets/tls-v2 "tls-until-$(Get-Date -Format yyyyMMdd-HHmmss)"
python infrastructure/ingestion/generate_secrets.py --tls-only
docker compose up -d --no-deps --force-recreate backend-ingestion fluent-bit-ingestion fluent-bit-opencanary-ingestion
python infrastructure/honeypots/manage.py stop
python infrastructure/honeypots/manage.py up
```

The last two commands restart the collectors of honeypots that were added on the website, so that they read the new certificate. Without such honeypots they do nothing.

Then run an assessment to confirm that events arrive.

## Problems

| Problem | What to do |
| --- | --- |
| `no configuration file provided` | Set `COMPOSE_FILE` in this terminal, and check that you are in the repository folder |
| `bind source path does not exist` | A secret is missing. Run the scripts of step 2; existing secrets are not replaced |
| A service is not running | `docker compose logs --tail 50 <service>` |
| Port 3100 is in use | Stop the other program that uses it |
| Website answers, but shows errors | Check that `postgres` is running and healthy |
| A request on the website keeps waiting | Start the runner with `assess.py --watch`, or use the demo launcher |
| A honeypot could not be started or created | The runner's window shows why. Check that Docker is running and has free memory |
| No new events | Run an assessment. It names the last step that worked. Check the certificate's date |
| Forgotten password | `docker compose run --rm --no-deps web-user set-password <user-name>` |

## Configuration

| What | Where |
| --- | --- |
| Services, networks, limits, published port | `infrastructure/compose.yaml`, `compose.dual.yaml` |
| Honeypots | `infrastructure/cowrie/`, `infrastructure/opencanary/` |
| Added honeypots | `infrastructure/honeypots/instances/`, written when they are created |
| Collectors | `infrastructure/fluent-bit/` |
| Passwords and certificates | `secrets` folders in `infrastructure/postgres`, `rabbitmq` and `ingestion` |
| Detection rules | On the website: Alerts, then **Detection rules** |
| Automatic deletion of old events | On the website: [Settings](retention.md) |
| Development environment | [README](../README.md#environment-configuration) |
