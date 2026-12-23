---
title: Try the dashboard with Docker Compose
type: how-to
audience: [admin]
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings:
  - APP_MODE
enabled_by:
---

# Try the dashboard with Docker Compose

Start the whole product on one machine that only has Docker, sign in, and upload a first report.

## Read this first {#read-this-first}

!!! warning "This is a trial installation, not a production installation"
    It runs on one machine, you reach it from that machine only, and the addresses are plain http. Use it to look at the product with a report of your own. Do not put data in it that you cannot lose, and do not open it to other machines.

What it has and lacks:

- **One machine, http, no TLS.** The dashboard and Keycloak, the sign-in service, listen on `127.0.0.1` (ports 8080 and 8081) and nowhere else.
- **Development mode.** The installation runs with `APP_MODE` set to `development`, which is what lets the sign-in work over http. In this mode the e-mails and the Slack and Teams messages are suppressed ([Mail server, SIEM forwarding, and application mode](../administration/mail-siem-and-mode.md)).
- **No backup, no second machine.** Nothing takes backups for you, and nothing takes over when the machine fails. [Back up](maintain-docker-compose.md#backup) shows how to take one by hand.
- **One scan runner, and Run scan is on.** The installation starts a scan runner and switches Run scan on with Trivy, Semgrep and Gitleaks. A public repository on github.com or gitlab.com needs no token; any other needs a connection with a token of your own ([Run a scan](#run-scan)).
- **Nothing connected by default, except the runner's scanner data.** Threat intelligence downloads are off until an administrator answers [the question about them](../threat-intel/sources-and-feed.md#first-run-question) after sign-in; AI review, source code and Jira connections are off until an administrator sets them up. The scan runner downloads its scanner databases from the internet on its first start ([What leaves the machine](#outbound)).

For a team, or for data you cannot lose, [install it on Kubernetes](installation-guide.md).

## What you need {#requirements}

- **Docker with Compose, on x86_64 or aarch64.** `docker compose version` must print a version. It was run, with images built from the source, with Docker 29.1.3 and Compose 2.40.3 on Ubuntu 24.04, on x86_64 and on aarch64. Other versions, Docker Desktop and the older `docker-compose` command were not tried ([Supported versions](supported-versions.md)).
- **About 2.3 GiB of memory** for the installation when it is idle, and more while a scan runs. Keycloak and the dashboard took about 0.8 GiB each, the scan runner 0.3 GiB while it was still downloading its scanner data, and the scheduler, PostgreSQL and Valkey the rest. The scan runner may use up to 4 GiB, its limit; in our run, with a small repository, its highest reading was 0.7 GiB. If you turn the threat intelligence downloads on, the dashboard takes up to about 1.2 GiB during the first one, which lasts a few minutes, and about 0.9 GiB afterwards. Rounded.
- **About 10 GB of disk**, plus room for your data: about 4.8 GB for the images (the dashboard about 0.8 GB, the scan runner about 2.4 GB, PostgreSQL, Valkey and Keycloak about 1.6 GB together) and about 3.4 GiB for the scanner data the runner downloads ([Run a scan](#run-scan)). The threat intelligence downloads, if you turn them on, take about 1.4 GB more in PostgreSQL's volume: about 0.5 GB of data, the rest its write-ahead log. The dashboard and the scan runner were measured on linux/amd64 on 2026-12-22, the threat intelligence downloads on 2026-12-23.
- **A Linux or macOS shell** with `curl`, `tar` and `gzip`. A Windows shell was not tried.
- **Free ports 8080 and 8081** on the machine, or other ports you set before the first start ([Change a setting](#settings)).
- **Internet access** for the download. You need neither Git nor a build.

## Get the files {#get-the-files}

These commands download release @APP_VERSION@ and open its directory `deploy/compose`:

```
mkdir dashboard-@APP_VERSION@
curl -fsSL https://github.com/sabotix/sabotix/archive/refs/tags/v@APP_VERSION@.tar.gz | tar -xz -C dashboard-@APP_VERSION@ --strip-components=1
cd dashboard-@APP_VERSION@/deploy/compose
```

Run every later command of this page in this directory.

## Start the installation {#start}

1. If you want other ports or another e-mail address, set them now ([Change a setting](#settings)).
2. Name the published images of this release in the file `.env`:

    ```
    cat >> .env <<'EOF'
    INSTALL_DASHBOARD_IMAGE=ghcr.io/sabotix/dashboard:@APP_VERSION@
    INSTALL_KEYCLOAK_IMAGE=ghcr.io/sabotix/keycloak:@APP_VERSION@
    INSTALL_RUNNER_IMAGE=ghcr.io/sabotix/scan-runner:@APP_VERSION@
    EOF
    ```

3. Start everything:

    ```
    docker compose up -d --wait
    ```

4. Wait until the command returns. It returns when every service that keeps running reports healthy, and its exit code is 0. The first start takes longer than the later ones, because Docker downloads the images.
5. Check the services:

    ```
    docker compose ps
    ```

    `postgres`, `valkey`, `keycloak`, `web` and `scheduler` are listed as healthy, and `runner`, the scan runner, as running (it has no health check). `init`, `keycloak-upgrade` and `runner-init` are not listed: they run once on every start and exit. `init` writes the secret values and the files the other services read; `keycloak-upgrade` gives an older installation the access that newer Keycloak versions ask for; `runner-init` registers the scan runner.

If the command ends with an error, or a service is not healthy, read its log: `docker compose logs web` (or `keycloak`, `postgres`, `scheduler`).

You write no password: `init` makes the passwords and keys on the first start and keeps them.

## Build the images yourself {#build-from-source}

Instead of the published images you can build all three from the source you downloaded. Do not write the three image lines into `.env`, and start with:

```
docker compose -f compose.yml -f build.compose.yml up -d --wait --build
```

The build downloads public base images and the scanners.

## Sign in as the first administrator {#first-sign-in}

1. Print the first administrator's temporary password:

    ```
    docker compose run --rm init show
    ```

    It prints two lines:

    ```
    First administrator (user name: admin), temporary password: <64 characters>
    Keycloak administrator (user name: temp-admin, realm master), temporary password: <64 characters>
    ```

    The second line is for Keycloak's own administration. You do not need it to use the dashboard.

2. Open `http://localhost:8080` in a browser. Type this address exactly: `http://127.0.0.1:8080` leads to an error at Keycloak, because the sign-in client of this installation only knows `localhost`.
3. Select **Continue**. The browser goes to Keycloak's sign-in page at `keycloak.localhost:8081`.
4. Sign in with the user name `admin` and the temporary password.
5. Keycloak asks for a new password. Set one.
6. The dashboard opens. Your account has the `admin` role, which the dashboard takes from your Keycloak group `admin` at this first sign-in.

The first page also asks about **Threat intelligence downloads**. **Turn on and download now** downloads public EPSS, KEV and advisory files at once; **Keep off** downloads nothing ([What leaves the machine](#outbound)).

If your browser cannot open `keycloak.localhost`, most systems resolve a name ending in `.localhost` to the machine itself, but yours does not. Add this line to the hosts file of the machine (`/etc/hosts` on Linux and macOS, `C:\Windows\System32\drivers\etc\hosts` on Windows), then reload the page:

```
127.0.0.1 keycloak.localhost
```

## What to set up next {#set-up-next}

[First setup](../start/first-setup.md) lists what to set after the first sign-in, in order.

## Upload a first report {#first-report}

The installation starts empty. Create a Product and a Project (**Inventory › Project management**), make an API token and upload a report with Import API v3 from the same machine, to `http://localhost:8080`. [Getting scans in](../scans/getting-scans-in.md) describes each step.

## Run a scan {#run-scan}

What is on after the first start:

- Run scan is on, with three scanners: Trivy (dependencies), Semgrep (source code, with the bundled open rules) and Gitleaks (secrets). **Settings › Scans** shows and changes this ([Manual scans](../scans/manual-scans.md)).
- The scans go to the installation's own scan runner, the service `runner`. It is listed under **Settings › Runners** as `compose-runner` ([Manage scan runners](../administration/scan-runners.md)).
- No repository host is connected.

On its first start the runner downloads the databases of the scanners that are on: two for Trivy. Trivy's data was in place about 100 seconds after the runner started on a fast network; a slower one takes longer. OSV-Scanner and Grype are off: the runner downloads nothing for them and does not run them if you switch them on. It refreshes the data once a day. Semgrep and Gitleaks need no data and can run at once; a Trivy scan waits until the runner has Trivy's data.

To scan a repository (a public one on github.com or gitlab.com needs no step 1, but has [limits](../scans/manual-scans.md#public-repository)):

1. Add a connection for the repository's host under **Integrations › Connections**, with a token of your own that can read the repository ([GitLab connection](../integrations/gitlab.md)). The address must be https. If the host uses a certificate of an internal certificate authority, paste that authority under **Corporate CA (PEM)**.
2. Under **Inventory › Project management**, select **Add a Project step by step** and follow the steps; for a public repository, enter its full https address ([Add a Project step by step](../projects/customer-onboarding.md)). To do it by hand, select **New Product**, then **Create Project**, then the Project's name and **Create Environment**, and enter the repository address.
3. Open **Scans › Run scan**, choose the Environment, enter the branch, choose a scanner and select **Run now** ([Launching a manual scan](../scans/manual-scans.md#run)).

The host must be reachable from the machine: the runner clones from there.

To switch scans off, turn off **Settings › Scans › General › Enable Scans**. The runner itself keeps running and refreshing its data. `docker compose stop runner` stops it until the next `docker compose up`.

## Scan a web application {#dast}

ZAP scans of web applications run on a second runner, which starts only with the profile `dast`:

```
docker compose --profile dast up -d --wait
```

It is listed under **Settings › Runners** as `compose-dast-runner` with the tag `dast`, and its first start adds ZAP to the scanners ([DAST scans](../scans/dast-scans.md)). The profile downloads ZAP's image: 1.2 GB, 3.6 GB on disk. A passive scan of a test application took about 20 seconds and up to 0.9 GiB of memory. Once you have used the profile, stop with `docker compose --profile dast down`: plain `down` leaves its containers.

The runner refuses private addresses. To scan an application on your own network, add its addresses to `.env` and run the command again:

```
RUNNER_DAST_ALLOWED_TARGET_CIDRS=10.20.0.0/24
```

List only what you mean to scan: ZAP sends requests to any address in that range that a scan definition names. The runner shares a network only with `web` and `runner`; PostgreSQL, Valkey and Keycloak are out of its reach.

## Change a setting before the first start {#settings}

The installation reads a few settings from the file `.env` next to `compose.yml`. None is required. `env.example` lists and explains them; add the ones you want to `.env`. These three are the ones to know:

```
INSTALL_DASHBOARD_PORT=8080
INSTALL_KEYCLOAK_PORT=8081
INSTALL_ADMIN_EMAIL=admin@example.com
```

The first two are the ports on this machine. When you change one, the address you open changes with it: with `INSTALL_DASHBOARD_PORT=9090` it is `http://localhost:9090`. The last line is the e-mail address of the first administrator.

Do this before the first start. Keycloak makes its realm from these addresses once, on the first start, and does not make it again. To change them later, remove the installation ([Remove it](maintain-docker-compose.md#remove)) and start again; you lose its data.

## What leaves the machine {#outbound}

After the images are in place, the dashboard, the scheduler, PostgreSQL and Valkey make no connection to another host. This was checked during a first start and a sign-in. These are the connections that do leave the machine:

- **Downloads you start.** Docker pulls the images of the dashboard, Keycloak and the scan runner from `ghcr.io`, the PostgreSQL and Valkey images from Docker Hub and, with the profile `dast`, ZAP's from `ghcr.io`. These need the network.
- **The scan runner.** On its first start, and then once a day, the runner downloads its scanner databases from the scanners' own public sources ([Run a scan](#run-scan)). A scan clones its repository from the host you connected.
- **Threat intelligence downloads, if an administrator turns them on.** Before the question is answered, the dashboard asks no host for threat data by itself. After **Turn on and download now**, it downloads whole public files from three hosts, at once and then every night: the EPSS scores (about 3 MB) from `epss.empiricalsecurity.com`, the CISA KEV catalog (about 2 MB) from `www.cisa.gov`, and the OSV advisory archives (about 310 MB together) from `osv-vulnerabilities.storage.googleapis.com`. The requests say nothing about your projects, packages or findings; the three hosts see your network address, and the OSV host also sees which ecosystems are selected. After **Keep off**, nothing is downloaded ([Threat intelligence sources](../threat-intel/sources-and-feed.md#first-run-question)).
- **What an administrator turns on.** The dashboard contacts no other host until an administrator turns a path on or sets it up, or a person adds or scans a public repository: threat intelligence downloads, an AI review provider with your own key, source code and Jira connections, a mail server, a chat webhook or a SIEM. **Integrations › Connected features** lists every path, whether it is on and where it goes ([Install on Kubernetes](installation-guide.md#air-gapped)).

## See also {#see-also}

- [Run and maintain the Docker Compose installation](maintain-docker-compose.md)
- [Install on Kubernetes](installation-guide.md)
- [Supported versions](supported-versions.md)
- [Getting scans in](../scans/getting-scans-in.md)
- [Mail server, SIEM forwarding, and application mode](../administration/mail-siem-and-mode.md)
- [Threat intelligence sources](../threat-intel/sources-and-feed.md)
