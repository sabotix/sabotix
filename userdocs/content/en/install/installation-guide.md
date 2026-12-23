---
title: Install on Kubernetes
type: how-to
audience: [admin]
verified: 0.9.15
updated: 2026-12-23
endpoints:
  - auth.login
  - auth.callback
  - licence.page
  - config.connected_features
  - config.settings
  - config.test_keycloak
  - health
  - ready
settings:
  - APP_MODE
  - DATABASE_URL
  - FLASK_SECRET_KEY
  - SETTINGS_ENCRYPTION_KEY
  - VALKEY_URL
  - DASHBOARD_URL
  - KEYCLOAK_URL
  - KEYCLOAK_REALM
  - KEYCLOAK_CLIENT_ID
  - KEYCLOAK_CLIENT_SECRET
  - KEYCLOAK_MANAGER_GROUP
  - SECOPS_LICENCE_REQUIRED
  - PROXY_FIX_X_FOR
  - PROXY_FIX_X_PROTO
  - GUNICORN_WORKERS
  - DB_POOL_SIZE
  - DB_MAX_OVERFLOW
  - DISABLE_SCHEDULER
  - INTEL_FEED_URL
  - INTEL_FEED_LICENCE_KEY
enabled_by:
---

# Install on Kubernetes

Install the dashboard and what it needs with two Helm charts, and sign in as the first administrator.

## What was tried {#what-was-tried}

!!! warning "Not yet run with the real application image"
    The two charts were installed on k3s with a stand-in for the application image. Upgrade, restore and the Ingress example on this page were not run on a cluster. Try them on a cluster you can lose first.

| Chart | What it installs |
|---|---|
| `charts/dashboard` | The web pods, one scheduler pod and a Service; optionally an Ingress or HTTPRoute and a NetworkPolicy. |
| `charts/dashboard-deps` | PostgreSQL 18, Valkey, Keycloak with its realm, a nightly database dump and optionally a Cloudflare tunnel. One server each, no high availability. |

The charts create no Secret and hold no secret value. They install no [scan runner](#scan-runner). To try the product on one machine instead, use [Docker Compose](try-with-docker-compose.md).

## Before you start {#before-you-start}

- **Kubernetes 1.30 or later** with a network plugin that enforces NetworkPolicy, on x86_64 or aarch64 nodes. The charts were not tried on aarch64.
- **Helm 3**, `kubectl`, `openssl`, `curl` and `tar` on your machine.
- **A default StorageClass.** The volumes are 15 GiB for PostgreSQL, 10 GiB for the dumps and 1 GiB for Valkey.
- **Free capacity.** With the default values the pods request 1.6 CPUs and 3.7 GiB of memory. `charts/dashboard/ci/single-node-tunnel-values.yaml` holds smaller values, for one node with 2 CPUs and 8 GiB.
- **Two host names with TLS**, one for the dashboard and one for Keycloak, the sign-in service. This page uses `dashboard.example.com` and `auth.example.com`.

## Get the charts {#get-the-charts}

The charts are in the source of each release. Run every later command of this page in the directory these commands make:

```
mkdir dashboard-@APP_VERSION@
curl -fsSL https://github.com/sabotix/sabotix/archive/refs/tags/v@APP_VERSION@.tar.gz | tar -xz -C dashboard-@APP_VERSION@ --strip-components=1
cd dashboard-@APP_VERSION@
```

## Make the Secrets {#secrets}

Do this once. Some values go into two Secrets and must be the same in both.

```
kubectl create namespace dashboard-deps
kubectl create namespace dashboard
umask 077; dir=$(mktemp -d)
for n in superuser-password dashboard-password keycloak-password valkey client-secret admin-password first-admin-password flask settings; do
  openssl rand -hex 32 | tr -d '\n' > "$dir/$n"
done
kubectl -n dashboard-deps create secret generic postgresql-auth --from-file="$dir/superuser-password" \
  --from-file="$dir/dashboard-password" --from-file="$dir/keycloak-password"
kubectl -n dashboard-deps create secret generic valkey-auth --from-file=password="$dir/valkey"
kubectl -n dashboard-deps create secret generic keycloak-auth --from-file=db-password="$dir/keycloak-password" \
  --from-file="$dir/admin-password" --from-file="$dir/client-secret" --from-file="$dir/first-admin-password"
cat > "$dir/dashboard.env" <<EOF
DATABASE_URL=postgresql://dashboard:$(cat "$dir/dashboard-password")@postgresql.dashboard-deps.svc:5432/dashboard
VALKEY_URL=redis://:$(cat "$dir/valkey")@valkey.dashboard-deps.svc:6379/0
KEYCLOAK_CLIENT_SECRET=$(cat "$dir/client-secret")
FLASK_SECRET_KEY=$(cat "$dir/flask")
SETTINGS_ENCRYPTION_KEY=$(cat "$dir/settings")
EOF
kubectl -n dashboard create secret generic dashboard-env --from-env-file="$dir/dashboard.env"
echo "$dir"
```

Copy the values from the directory the last line prints into a password manager, the [settings encryption key](#settings-encryption-key) above all. Then delete that directory.

## Choose how it is reached {#publish}

| | Cloudflare tunnel | Ingress controller |
|---|---|---|
| Open inbound port | none | 443 |
| Certificates | Cloudflare's | yours |
| Keycloak | published by the chart, sign-in paths only | you write the Ingress |
| Accounts from the dashboard | yes | no, see below |

In both cases you write two files, `deps.yaml` and `dashboard.yaml`. Set the public addresses before the first install: Keycloak makes its realm from them once.

### With a Cloudflare tunnel {#tunnel}

1. Make a tunnel in Cloudflare and save its token, and nothing else, in a file. Then:

    ```
    kubectl -n dashboard-deps create secret generic tunnel-token --from-file=token=<token file>
    ```

2. In Cloudflare, let both public names of the tunnel lead to `http://tunnel-gateway:8080`, and switch on "Always Use HTTPS".
3. Make the certificate of Keycloak's address inside the cluster:

    ```
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=auth.example.com" \
      -addext "subjectAltName=DNS:auth.example.com" -keyout tls.key -out tls.crt
    kubectl -n dashboard-deps create secret tls tunnel-gateway-tls --cert=tls.crt --key=tls.key
    kubectl -n dashboard create configmap gateway-ca --from-file=ca.crt=tls.crt
    ```

4. Pick a free address in your cluster's Service range. The files below use `10.43.0.60`, an address of k3s's range.

`deps.yaml`:

```
dashboard: {url: https://dashboard.example.com}
keycloak:
  url: https://auth.example.com
  firstAdminEmail: admin@example.com
  image: ghcr.io/sabotix/keycloak:@APP_VERSION@
tunnel: {enabled: true, internalClusterIP: 10.43.0.60}
```

`dashboard.yaml`:

```
image: {repository: ghcr.io/sabotix/dashboard}
config:
  dashboardUrl: https://dashboard.example.com
  keycloak: {url: https://auth.example.com}
hostAliases:
  - {ip: 10.43.0.60, hostnames: [auth.example.com]}
extraCA: {existingConfigMap: gateway-ca}
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: dashboard-deps}}
      podSelector: {matchLabels: {app.kubernetes.io/component: tunnel-gateway}}
```

The tunnel does not publish Keycloak's administration. The dashboard reaches it inside the cluster, through `hostAliases`. Requests over 100 MB are refused.

### With an ingress controller {#ingress}

This example uses the Traefik of k3s, in the namespace `kube-system`. Change the class and the namespace for another controller.

`deps.yaml`:

```
dashboard: {url: https://dashboard.example.com}
keycloak:
  url: https://auth.example.com
  firstAdminEmail: admin@example.com
  image: ghcr.io/sabotix/keycloak:@APP_VERSION@
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
```

`dashboard.yaml`:

```
image: {repository: ghcr.io/sabotix/dashboard}
config:
  dashboardUrl: https://dashboard.example.com
  keycloak: {url: https://auth.example.com}
ingress: {enabled: true, className: traefik, tls: {secretName: dashboard-tls}}
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
```

Make the two TLS Secrets from your certificates:

```
kubectl -n dashboard create secret tls dashboard-tls --cert=<certificate> --key=<key>
kubectl -n dashboard-deps create secret tls auth-tls --cert=<certificate> --key=<key>
```

The dependency chart has no Ingress for Keycloak. Save this one as `keycloak-ingress.yaml` and apply it after the [install](#install) with `kubectl apply -f keycloak-ingress.yaml`. It publishes what a sign-in needs, and not Keycloak's administration.

```
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: keycloak, namespace: dashboard-deps}
spec:
  ingressClassName: traefik
  tls: [{hosts: [auth.example.com], secretName: auth-tls}]
  rules:
    - host: auth.example.com
      http:
        paths:
          - {path: /realms/dashboard/protocol/openid-connect/, pathType: Prefix, backend: &kc {service: {name: keycloak, port: {number: 8080}}}}
          - {path: /realms/dashboard/login-actions/, pathType: Prefix, backend: *kc}
          - {path: /realms/dashboard/broker/, pathType: Prefix, backend: *kc}
          - {path: /realms/dashboard/.well-known/openid-configuration, pathType: Exact, backend: *kc}
          - {path: /resources/, pathType: Prefix, backend: *kc}
```

With this Ingress people sign in and get their role from their group. The dashboard cannot create accounts, reset passwords or read groups, because Keycloak's administration is not published. Manage accounts with Keycloak's own tool, inside its pod:

```
kubectl -n dashboard-deps exec -it deploy/keycloak -- /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master --user temp-admin
```

## Install {#install}

1. Install both charts. Do not add `--wait` to the first command: the volume of the dumps is bound only when the first dump runs.

    ```
    helm upgrade --install deps charts/dashboard-deps -n dashboard-deps -f deps.yaml
    helm upgrade --install dashboard charts/dashboard -n dashboard -f dashboard.yaml
    ```

2. Wait for the web pods. The first start creates the database tables and takes longer:

    ```
    kubectl -n dashboard rollout status deployment/dashboard-web --timeout=15m
    ```

3. Check that the database is complete:

    ```
    curl -fsS https://dashboard.example.com/ready
    ```

    Look for `"schema":"current"`. `/ready` also answers 200 when it has waited three minutes for the tables, and then says `behind`; wait, and read `kubectl -n dashboard logs deployment/dashboard-web`.

## Sign in as the first administrator {#first-administrator}

1. Read the temporary password of the user `admin`:

    ```
    kubectl -n dashboard-deps get secret keycloak-auth -o jsonpath='{.data.first-admin-password}' | base64 --decode; echo
    ```

2. Open `https://dashboard.example.com`, select **Continue**, sign in and set a new password.
3. Open **Administration › Authentication** and select **Test Connection**.

After sign-in, the dashboard also asks about **Threat intelligence downloads**: whether to download public EPSS, KEV and advisory files. It downloads none of them by itself until you answer ([The question on a new installation](../threat-intel/sources-and-feed.md#first-run-question)).

Keycloak's own administrator, `temp-admin` in the realm `master`, is temporary. Make a permanent one and delete it. [First setup](../start/first-setup.md) lists what to set next.

## Add a scan runner {#scan-runner}

Scans need a scan runner, and the charts install none. [Install a scan runner](../administration/install-scan-runner.md) on a machine with Docker or in a cluster. Then open **Settings › Scans**, turn on **Enable Scans** and choose the scanners.

A runner inside the same cluster that calls the Service `dashboard-web` directly needs its namespace in `networkPolicy.ingressFrom`.

## Upgrade {#upgrade}

1. Read the release notes and [back up](#backup). A new version changes the database when it starts.
2. [Get the charts](#get-the-charts) of the new release, and copy `deps.yaml` and `dashboard.yaml` there.
3. In `deps.yaml`, change the version in `keycloak.image`. The application image follows the chart's version.
4. Run the two `helm upgrade` commands of [Install](#install) again.

The old web pods serve until the new ones are ready. Keycloak does not import its realm again.

## Back up {#backup}

Every night both databases are dumped to the volume `pg-backups`, and seven days are kept. The volume is in the same cluster, so take copies away from it:

```
kubectl -n dashboard-deps exec postgresql-0 -- pg_dump -U postgres -Fc dashboard > dashboard.dump
kubectl -n dashboard-deps exec postgresql-0 -- pg_dump -U postgres -Fc keycloak > keycloak.dump
```

The files hold secrets in clear text. Keep them readable only by you. Keep the values of [the Secrets](#secrets) apart from them: a restore needs both.

## Restore {#restore}

Restore into a new installation whose Secrets hold the old values, installed with the same two files.

1. Stop what uses the databases:

    ```
    kubectl -n dashboard scale deployment dashboard-web dashboard-scheduler --replicas=0
    kubectl -n dashboard-deps scale deployment keycloak --replicas=0
    ```

2. Make both databases empty and load the files:

    ```
    for db in dashboard keycloak; do
      kubectl -n dashboard-deps exec postgresql-0 -- dropdb -U postgres --force "$db"
      kubectl -n dashboard-deps exec postgresql-0 -- createdb -U postgres -O "$db" "$db"
      kubectl -n dashboard-deps exec postgresql-0 -- psql -U postgres -c "REVOKE ALL ON DATABASE $db FROM PUBLIC"
      kubectl -n dashboard-deps exec -i postgresql-0 -- pg_restore -U postgres -d "$db" --exit-on-error < "$db.dump"
    done
    ```

3. Start again, with as many web pods as your values name (2 by default):

    ```
    kubectl -n dashboard-deps scale deployment keycloak --replicas=1
    kubectl -n dashboard scale deployment dashboard-scheduler --replicas=1
    kubectl -n dashboard scale deployment dashboard-web --replicas=2
    ```

## Uninstall {#uninstall}

```
helm uninstall dashboard -n dashboard
helm uninstall deps -n dashboard-deps
```

The volumes and your Secrets stay. To delete them too, and with them all data:

```
kubectl delete namespace dashboard dashboard-deps
```

## Your own PostgreSQL, Keycloak and Valkey {#own-services}

Install `charts/dashboard` only. Make the Secret `dashboard-env` in its namespace with the five keys of [Make the Secrets](#secrets), and name your Keycloak under `config.keycloak` in `dashboard.yaml`.

### PostgreSQL 18 {#prepare-postgresql}

Create an empty database and a user that owns it: the dashboard creates and updates its own tables. Each web pod opens at most `GUNICORN_WORKERS` × (`DB_POOL_SIZE` + `DB_MAX_OVERFLOW`) connections, 80 by default. Count one more web pod for a rolling update and 20 for the scheduler, and stay below the server's `max_connections`. Set `tcp_keepalives_idle = 60`, `tcp_keepalives_interval = 10` and `tcp_keepalives_count = 3` on the server, so that a lost connection is dropped in about 90 seconds.

### Keycloak {#prepare-keycloak}

In a realm of yours:

1. Create an OpenID Connect client with client authentication and the service account on.
2. Set the return address `https://dashboard.example.com/auth/callback`, and `https://dashboard.example.com/auth/login` as the address after sign-out.
3. Give the client's service account the `manage-users` role of the `realm-management` client.
4. From Keycloak 26.8.2 on, add the client scope `kc-admin-api` to the client's default scopes. Without it people sign in, but the dashboard cannot create accounts or read groups.
5. Add a "Group Membership" mapper, so that the token carries a `groups` claim.
6. Create the groups that give people their role: `admin`, `sec-admin`, `product-owner` and `manager` (the last name is the setting `KEYCLOAK_MANAGER_GROUP`). A person in none of them is a `user`.
7. Give every account an e-mail address. A sign-in without one is refused.

The sign-in theme is the file `/app/deploy/compose/keycloak/login-theme.jar` of the application image. Put it into your Keycloak's `providers` directory and choose the theme `secops` for the realm, or keep Keycloak's own pages.

### Valkey {#prepare-valkey}

Valkey holds the sessions, the cache and the scheduler's lock. Without it, run the scheduler and one web pod only.

## Settings the dashboard reads {#configure}

The chart sets these from your Secret and your values.

| Name | What it holds |
|---|---|
| `DATABASE_URL` | The PostgreSQL address, with its password. |
| `FLASK_SECRET_KEY` | A long random value that signs sessions. Required in production mode. |
| `SETTINGS_ENCRYPTION_KEY` | See [Settings encryption key](#settings-encryption-key). |
| `VALKEY_URL` | The address of Valkey. |
| `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET` | Keycloak and the dashboard's client. |
| `APP_MODE` | `production` by default: secure cookies, strict transport header. |
| `DASHBOARD_URL` | The public address. |
| `PROXY_FIX_X_FOR`, `PROXY_FIX_X_PROTO` | The number of proxies in front whose forwarded headers are trusted. 1 for the tunnel and for one ingress controller. |
| `DISABLE_SCHEDULER` | `1` on the web pods while a scheduler pod runs the scheduled jobs. |

### Settings encryption key {#settings-encryption-key}

Tokens, passwords and keys that people enter on the settings pages are stored in the database. A later version stores them encrypted under `SETTINGS_ENCRYPTION_KEY`; this version reads such values and encrypts nothing by itself.

- It is exactly 64 hexadecimal characters, for example from `openssl rand -hex 32`. Another form is ignored and logged.
- It is optional now. The next version will refuse to start in production mode without it.
- Keep a copy away from the database backups. A lost key cannot be recovered, and the values encrypted under it have to be entered again.
- **Operations › Job health** shows whether the key is present. See [Encrypted secret settings](../administration/job-health-and-audit.md#encrypted-settings).

## Licence page, intel feed and included AI service {#licence-feed-ai}

The dashboard needs no licence key, and no feature is locked without one. The code also has a licence page, a client for a signed intel feed and an included AI service, made for hosted services that are not offered.

- Leave `SECOPS_LICENCE_REQUIRED` unset. Set, it locks nothing, but AI review sends nothing to any provider and everyone sees a band that says updates are paused.
- Leave `INTEL_FEED_URL` and `INTEL_FEED_LICENCE_KEY` unset. This version accepts no licence file and no feed package.
- Threat intelligence comes from [public sources](../threat-intel/sources-and-feed.md). AI review works with [a provider you connect](../administration/ai-review-settings.md) with your own key.

## Install without internet access {#air-gapped}

The dashboard contacts no other host until an administrator turns a path on. The **Connected features** page lists every path, whether it is on and where it goes.

1. Bring the images and the source of the release into your network, and name your registry in `dashboard.yaml` and `deps.yaml`. `charts/dashboard-deps/values.yaml` names the other images.
2. After the first sign-in, select **Keep off** on the card **Threat intelligence downloads**.
3. Upload the EPSS and KEV files by hand on **Settings › Vuln intelligence**, and the OSV advisory files on **Settings › Advisory**.
4. Give the scan runners their scanner databases from inside your network.
5. Leave **Settings › Scans › Runner › Scan public repositories without a token** off, as it is at first.

## See also {#see-also}

- [Supported versions](supported-versions.md)
- [Install a scan runner](../administration/install-scan-runner.md)
- [Manage users and authentication](../administration/users-and-authentication.md)
- [Roles and access](../start/roles-and-access.md)
