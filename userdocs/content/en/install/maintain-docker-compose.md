---
title: Run and maintain the Docker Compose installation
type: how-to
audience: [admin]
public: false
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings: []
enabled_by:
---

# Run and maintain the Docker Compose installation

Find the data of a [Docker Compose installation](try-with-docker-compose.md), stop and start it, upgrade it, back it up, restore it and remove it. Run every command in the directory that holds `compose.yml`.

## Where the data is {#data}

Docker keeps the data in volumes that belong to the Compose project, `appsec-dashboard`. `docker volume ls` lists them with the prefix `appsec-dashboard_`.

| Volume | What it holds |
|---|---|
| `pgdata` | PostgreSQL's data: the dashboard's database and Keycloak's database. |
| `secrets` | Every generated password and key, written by `init`. |
| `pg-init`, `keycloak-import` | Files `init` copies out of the application image on every start: the database set-up script and Keycloak's realm file. |

`pgdata` and `secrets` belong together. The database passwords are in both, so a database without its `secrets` volume, or the other way round, does not start.

## Stop and start {#stop-start}

| Command | What it does |
|---|---|
| `docker compose stop` | Stops the containers. Nothing is removed. |
| `docker compose up -d --wait` | Starts them again, or starts what is stopped. |
| `docker compose down` | Removes the containers and the network. The volumes stay, so the data and the passwords stay. |

Valkey keeps the sessions in memory only, so after it restarts, which `stop` and `down` cause, everyone signs in again. The services have the restart policy `unless-stopped`: Docker starts them again when Docker itself starts, unless you stopped them.

## Upgrade {#upgrade}

1. [Back up](#backup) first. A new version changes the database when it starts; the way back to the version before is your backup.
2. Download the files of the new release into a new directory, as in [Get the files](try-with-docker-compose.md#get-the-files), and copy your `.env` there.
3. In that `.env`, change the version in the three image lines. With the old lines the old images keep running.
4. In the new directory, run `docker compose up -d --wait`. If you build the images yourself, use the command of [Build the images yourself](try-with-docker-compose.md#build-from-source).

The data stays in its volumes. Keycloak upgrades its own database when a newer version starts.

An installation that ran a Keycloak older than 26.8.2 needs one more permission, and `keycloak-upgrade` adds it by itself. It signs in as `temp-admin` for that. If you deleted that account or changed its password, read `docker compose logs keycloak-upgrade`: it prints the step to do by hand. Until then people can sign in, but the dashboard cannot create accounts or read groups. The volume `keycloak-providers` of such an installation is no longer used.

`web` applies every database change between the old and the new version when it starts, and `/ready` answers 503 until it has finished. If the command ends with an error or `web` stays unhealthy, read `docker compose logs web`.

## Back up {#backup}

A backup is two files. Take both, from the directory that holds `compose.yml`, while the installation runs:

```
docker compose exec -T postgres pg_dumpall -U postgres | gzip > dashboard-backup.sql.gz
docker compose run --rm -T init export-secrets > dashboard-secrets.tar
chmod 600 dashboard-backup.sql.gz dashboard-secrets.tar
```

- `dashboard-backup.sql.gz` is a dump of the dashboard's database and of Keycloak's, with the database roles.
- `dashboard-secrets.tar` holds the generated passwords and keys.

**Keep both files like secrets.** The dump holds the sign-in client secret and the token of every connection you added in clear text, and the password hash of every account. The tar holds every generated password. Keep them away from the installation, readable only by you. Nothing schedules a backup.

## Restore {#restore}

Restore into an installation that has never been started: on another machine, or on this one after you removed the installation with `docker compose --profile "*" down -v`. Use the same `.env` as the installation the backup came from: the dump holds Keycloak's realm with the addresses of that installation.

The order matters. **The secrets go in before the first start.** If the installation starts once, it makes passwords of its own that the dump no longer matches: Keycloak restarts again and again with `password authentication failed` and `up -d --wait` ends with an error.

1. Put `dashboard-backup.sql.gz` and `dashboard-secrets.tar` next to `compose.yml`.
2. Put the old installation's passwords into the new `secrets` volume:

    ```
    docker compose run --rm -T init import-secrets < dashboard-secrets.tar
    ```

    The last line is `init: imported the raw secret values; start the installation as usual`. It refuses with one line that starts with `init: refused:`, and changes nothing, when the installation already has passwords or the tar holds other files than `export-secrets` writes.

3. Start PostgreSQL alone:

    ```
    docker compose up -d --wait postgres
    ```

4. Drop the empty databases and roles that the first start of PostgreSQL made, so that the dump can create its own:

    ```
    docker compose exec -T postgres psql -U postgres -c 'DROP DATABASE dashboard' -c 'DROP DATABASE keycloak' -c 'DROP ROLE dashboard' -c 'DROP ROLE keycloak'
    ```

5. Load the dump:

    ```
    gunzip -c dashboard-backup.sql.gz | docker compose exec -T postgres psql -U postgres -d postgres -X -q > /dev/null
    ```

    The one line `ERROR:  role "postgres" already exists` is expected: the installation already has that role. Any other `ERROR` line means the restore did not work.

6. Start everything:

    ```
    docker compose up -d --wait
    ```

7. Open `http://localhost:8080` and sign in with the administrator password of the old installation.

## Remove the installation {#remove}

```
docker compose --profile "*" down -v
```

This removes the containers, the network and every volume: the data and the passwords are gone. Docker keeps the images; `docker image rm` removes one.

## See also {#see-also}

- [Try the dashboard with Docker Compose](try-with-docker-compose.md)
- [Install on Kubernetes](installation-guide.md)
- [Supported versions](supported-versions.md)
