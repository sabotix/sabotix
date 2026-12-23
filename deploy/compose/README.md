# Docker Compose installation

This directory starts the whole product on one machine that only has Docker: PostgreSQL, Valkey, Keycloak (sign-in), the dashboard and its scheduler. It is a trial installation. It listens on `127.0.0.1` over http, makes a database and passwords of its own on the first start, and takes no backup. It is not a production installation.

| File | What it is |
|---|---|
| `compose.yml` | The installation. |
| `build.compose.yml` | Builds the application image from this repository instead of pulling it. |
| `env.example` | The optional settings (ports, the first administrator's e-mail address). Copy it to `.env` before the first start. |
| `init/init.sh` | The `init` service: makes the secret values, writes the files the services read, and prints, exports or imports the secrets. |
| `keycloak/`, `postgres/` | Keycloak's realm file and PostgreSQL's set-up script, which `init` copies out of the application image, and `admin-scope.sh`, which is in the Keycloak image. |
| `runner.compose.yml` | The scan runner's fragment. `compose.yml` includes it (with `runner.box.yml` and `runner.box.env`), so the scan runner starts with everything else and Run scan works. |

From this directory, build the image and start everything, then read the first administrator's temporary password:

```
docker compose -f compose.yml -f build.compose.yml up -d --wait --build
docker compose run --rm init show
```

Then open `http://localhost:8080` and select **Continue**. Every base image the build pulls is public. Built from the published source tree on linux/amd64 (2026-12-22), the application image is about 0.8 GB and the scan runner image 2.4 GB. The Keycloak image is about 0.76 GB (linux/arm64).

With the published images of a release nothing is built: set `INSTALL_DASHBOARD_IMAGE`, `INSTALL_KEYCLOAK_IMAGE` and `INSTALL_RUNNER_IMAGE` in `.env` to `ghcr.io/sabotix/dashboard:<version>`, `ghcr.io/sabotix/keycloak:<version>` and `ghcr.io/sabotix/scan-runner:<version>`, then run `docker compose up -d --wait`.

The guide covers the rest. Requirements, the first sign-in and what leaves the machine: `userdocs/content/en/install/try-with-docker-compose.md`. Where the data is, upgrade, backup and restore, and removal: `userdocs/content/en/install/maintain-docker-compose.md`. The Turkish pages have the same names under `userdocs/content/tr/install/`. What to set up after the first sign-in is on the first setup page: `userdocs/content/en/start/first-setup.md` (Turkish: `userdocs/content/tr/start/first-setup.md`).
