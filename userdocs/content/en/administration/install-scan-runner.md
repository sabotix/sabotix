---
title: Install a scan runner
type: how-to
audience: [admin]
public: false
verified: 0.9.15
updated: 2026-12-23
endpoints:
  - scan_runners.new_runner
  - scan_runners.reset_runner_token
settings:
  - MANUAL_SCAN_DISPATCH_MODE
enabled_by:
---

# Install a scan runner {#install-a-scan-runner}

Start a scan runner on a machine with Docker or on Kubernetes, and create the first runner from the command line.

## Before you start {#before-you-start}

A scan runner is the scan runner image started with one of its own commands. It has two executors. `in-process`, the default, runs the scanners as processes inside the runner's container. `kubernetes` runs each scan as a Job in the cluster the runner itself runs in. In both cases set **Scan dispatch** to **Scan runners** ([Choose who starts scans](scan-runners.md#dispatch-mode)), or no runner is given a scan.

The runner connects to the dashboard over `https://`. `http://` is accepted only for `localhost` or a Compose service name, and only with `--allow-insecure-url` (or `SCAN_RUNNER_ALLOW_INSECURE_URL=true`). For a certificate of your own authority, give its file with `--tls-ca-file` or `REQUESTS_CA_BUNDLE`.

Use the runner image of the same release as the dashboard: `ghcr.io/sabotix/scan-runner:@APP_VERSION@`, built for x86_64 and aarch64. The runner needs outbound access to your repositories and to the data sources of the scanners.

## On a machine with Docker {#install-docker}

1. In the dashboard, [create a runner](scan-runners.md#create-a-runner) and copy its token.
2. On the runner's machine, put the token into a file that only you can read. Paste it, press Enter, then Ctrl+D:

    ```
    (umask 077; cat > runner-token)
    ```

3. Start the runner, with the address of your dashboard:

    ```
    docker run -d --name scan-runner --restart unless-stopped --init --user 0 \
      --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --cap-add DAC_OVERRIDE \
      --security-opt no-new-privileges:true --read-only \
      --tmpfs /workspace:size=2g,mode=0755 --tmpfs /tmp:exec,size=2g,mode=1777 \
      --tmpfs /var/run/secrets:size=1m,mode=0755 --tmpfs /etc/image-registry:size=1m,mode=0755 \
      --memory 4g --memory-swap 4g \
      --mount type=bind,source="$PWD/runner-token",target=/run/runner-secrets/token,readonly \
      -v scan-runner-data:/var/lib/scan-runner/data \
      -e SCAN_RUNNER_URL=https://dashboard.example.com \
      -e SCAN_RUNNER_TOKEN_FILE=/run/runner-secrets/token \
      -e SCAN_RUNNER_SCANNER_DATA=cache \
      -e SCAN_RUNNER_DATA_DIR=/var/lib/scan-runner/data \
      -e SCAN_RUNNER_SYSTEM_ID_FILE=/var/lib/scan-runner/data/.runner_system_id \
      -e SCAN_RUNNER_DATA_SCANNERS=Trivy,Semgrep,Gitleaks \
      ghcr.io/sabotix/scan-runner:@APP_VERSION@ run
    ```

4. Read its log with `docker logs scan-runner`. **Settings › Runners** shows whether the dashboard hears from the runner.
5. Open **Settings › Scans**, turn on **Enable Scans** and choose the scanners.

The runner downloads the data of the three scanners the command names on its first start and refreshes it once a day. A scan that needs data waits for it. These settings are the ones of the runner in the Docker Compose installation; this command was not run against a real dashboard.

## With the Docker Compose installation {#install-compose}

The Docker Compose installation already has a runner, so there is nothing to register. On every start, the one-time service `runner-init` makes sure the runner `compose-runner` exists and that its token is in the volume the service `runner` reads.

The installation itself is described in [Try the dashboard with Docker Compose](../install/try-with-docker-compose.md).

- To replace its token, [reset the token](scan-runners.md#reset-the-token) on the page and then run `docker compose up -d --wait`. `runner-init` finds that the file holds another token than the runner has, gives the runner a new one and writes the file.
- To run more copies of the runner, add `--scale runner=3` to `docker compose up -d`. The copies use the same token, and each runs one scan at a time.

## Register a runner with a configuration file {#register}

[Create the runner](scan-runners.md#create-a-runner) on the page, save its token in a file on the runner's machine, and run these commands in the scan runner image. The image's entry point is `/opt/scan-runner/runner.py`, so each command follows the image name.

```
register --url https://dashboard.example.com --token-file <token file>
run
reset-token
```

- `register` checks the token with the dashboard and writes `/etc/scan-runner/config.toml`, readable only by its owner, and `.runner_system_id` beside it. Keep that directory when the container is replaced. `--config` names another file, `--executor` chooses `in-process` or `kubernetes`, and `--name` sets the name written in the file. `--token <token>` also works, but it shows the token in the process list.
- `run` reads `config.toml` and asks for scans until it is stopped. It runs one scan at a time. On a stop signal it takes no new scan and finishes the one it has; a second signal cancels that scan.
- `reset-token` asks the dashboard for a new token and writes it where the current one came from. The old token stops working at once.

When `config.toml` does not exist and `SCAN_RUNNER_URL` and `SCAN_RUNNER_TOKEN_FILE` are set, `run` takes its configuration from the environment and `register` is not needed. `SCAN_RUNNER_EXECUTOR` chooses the executor. The token is always read from a file.

The exit codes are 0 (stopped), 1 (the dashboard cannot be reached or gave an unexpected answer), 2 (the configuration is not valid) and 3 (the token is refused).

With the `in-process` executor, the scan steps run as a separate user without privileges only when the runner is started as root with the capabilities `SETUID`, `SETGID`, `KILL`, `CHOWN` and `DAC_OVERRIDE`, and with `/workspace` and `/tmp` as mounts of their own. The service `runner` in `deploy/compose/runner.compose.yml` of the repository shows these container settings. Without them the steps run as the runner's own user and can read what the runner can, its token included. Even with them, the scans share the runner's kernel, container and network. For repositories of teams that do not trust each other, use the `kubernetes` executor.

## On Kubernetes {#install-kubernetes}

With the `kubernetes` executor, run the scan runner image with the command `run` as a Deployment inside the cluster. No chart or manifest for the runner is shipped: you write them, from the two tables below. The image digest for `SCAN_RUNNER_IMAGE` is printed by `docker buildx imagetools inspect ghcr.io/sabotix/scan-runner:@APP_VERSION@`. [Create the runner](scan-runners.md#create-a-runner), keep its token in a Secret mounted as a file, and set these variables:

| Variable | Required | What it holds |
|---|---|---|
| `SCAN_RUNNER_URL` | yes | The address of the dashboard. |
| `SCAN_RUNNER_TOKEN_FILE` | yes | The file that holds the runner token. |
| `SCAN_RUNNER_EXECUTOR` | yes | `kubernetes`. |
| `SCAN_RUNNER_NAMESPACE` | yes | The namespace the scan Jobs are made in. |
| `SCAN_RUNNER_IMAGE` | yes | The scan runner image the Jobs run, pinned by digest (`<image>@sha256:...`). The runner does not start with another form. |
| `SCAN_RUNNER_SERVICE_ACCOUNT` | no | The service account of the scan Jobs. Default `scan-runner`. |
| `SCAN_RUNNER_CALLBACK_URL` | no | The address a scan pod uploads its reports to. Default: `SCAN_RUNNER_URL`. |
| `SCAN_RUNNER_WORKSPACE_SIZE_LIMIT`, `SCAN_RUNNER_TMP_SIZE_LIMIT` | no | The sizes of a scan pod's two scratch volumes. Default `2Gi` each. |
| `SCAN_RUNNER_SCANNER_DB_VOLUME` | no | `pvc/<name>`, the scanner database volume. |
| `SCAN_RUNNER_SEMGREP_RULES_VOLUME` | no | `configmap/<name>` or `pvc/<name>`, local Semgrep rules. |
| `SCAN_RUNNER_FEED_CREDENTIAL_SECRET` | no | The Secret with the registry login of the intel feed. |

The volumes and the Secret must already exist in the namespace. The runner refuses a scan that names another one.

The service account of the runner's own pod needs, in that namespace only:

| Resource | Verbs |
|---|---|
| `jobs` (`batch`) | `create`, `get`, `list`, `delete` |
| `pods` | `list` |
| `pods/log` | `get` |
| `secrets`, `configmaps` | `create`, `update`, `delete`, `deletecollection` |
| `leases` (`coordination.k8s.io`) | `get`, `create`, `update` |

The scan Jobs are the same as in the **Direct (Kubernetes Job)** mode, so their namespace needs their service account, the restricted Pod Security profile and a network plugin that enforces NetworkPolicy.

## Create the first runner without the page {#create-from-command-line}

An automated installation can create a runner with a command in the application image, after the web service has started and prepared the database:

```
DISABLE_SCHEDULER=1 SKIP_MIGRATIONS=1 flask --app app scan-runner create --name <name> --token-file <absolute path>
```

The command writes the token to the file, readable only by its owner, and never prints it. `--tag` (repeatable) and `--no-run-untagged` set the tags and whether the runner takes scans without one. `--enable-scans Trivy,Semgrep,Gitleaks` also turns scans on with those scanners, and `--add-scans ZAP` adds scanners to the list; both work only in the call that creates the runner.

Running it again changes nothing when the file already holds the runner's token. When the file is missing or holds another token, the runner gets a new token and the file is written. The exit codes are 0 (done), 1 (refused), 2 (the command line is not valid) and 3 (unexpected failure).

## See also {#see-also}

- [Manage scan runners](scan-runners.md)
