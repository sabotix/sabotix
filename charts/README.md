# Helm charts

| Chart | What it installs |
|---|---|
| `dashboard` | The application: a web Deployment, a scheduler Deployment, a Service, and optionally an Ingress or HTTPRoute, a NetworkPolicy and a PodDisruptionBudget |
| `dashboard-deps` | What it needs on a cluster that has none of it: PostgreSQL 18, Valkey, Keycloak with its realm, a nightly database dump, and optionally a Cloudflare tunnel. One node, no high availability |

If you have your own PostgreSQL, Keycloak and Valkey, install `dashboard` only. From Keycloak 26.8.2 on, give the
dashboard's client the client scope `kc-admin-api`: without it people sign in, but the dashboard cannot create accounts or
read groups.

`dashboard-deps` runs the product's own Keycloak image, which has the sign-in theme inside: set `keycloak.image`. For a
stock Keycloak image set `keycloak.optimized: false` too.

You need Kubernetes 1.30 or later and a network plugin that enforces NetworkPolicy. The charts hold no secret value and
create no Secret: they read the ones you make. A scan runner is not part of the charts yet.

## Install both

Make the Secrets first, once. The two copies of a value must be the same: Keycloak's database password, and the client
secret that Keycloak and the dashboard share.

```bash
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
```

Keep a copy of the values in a password manager, `SETTINGS_ENCRYPTION_KEY` above all: what is encrypted under it cannot be
read without it. Then delete the directory.

```bash
helm upgrade --install deps charts/dashboard-deps -n dashboard-deps -f deps.yaml
helm upgrade --install dashboard charts/dashboard -n dashboard -f dashboard.yaml
```

Do not add `--wait` to the first command: the backup volume is bound only when the first dump runs.

Example values files are in `charts/*/ci/`; every value is explained in `charts/*/values.yaml`. The realm is imported once,
on Keycloak's first start, with the two public addresses in it: set `dashboard.url` and `keycloak.url` before that.

## The tunnel

With `tunnel.enabled`, the installation is published without an open inbound port:

```
browser -> Cloudflare -> cloudflared -> tunnel-gateway:8080 -> dashboard-web, keycloak
dashboard pods ---------------- https -> tunnel-gateway-internal:443 -> keycloak (with /admin/)
```

1. Make a tunnel in Cloudflare and store its token in a Secret, read from a file so that it stays out of the shell history:
   `kubectl -n dashboard-deps create secret generic tunnel-token --from-file=token=<file>`. The file holds the token only.
2. In Cloudflare, let both public names of the tunnel lead to `http://tunnel-gateway:8080`, and switch on "Always Use HTTPS".
3. Make the certificate of the in-cluster address (`auth.example.com` is Keycloak's public name):

   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=auth.example.com" \
     -addext "subjectAltName=DNS:auth.example.com" -keyout tls.key -out tls.crt
   kubectl -n dashboard-deps create secret tls tunnel-gateway-tls --cert=tls.crt --key=tls.key
   kubectl -n dashboard create configmap gateway-ca --from-file=ca.crt=tls.crt
   ```
4. Pick a free address of the cluster's Service range for `tunnel.internalClusterIP`, and give the dashboard chart
   `hostAliases`, `extraCA` and `networkPolicy` as in `dashboard/ci/single-node-tunnel-values.yaml`.

**Keycloak's administration is not published.** The gateway passes only the paths a sign-in needs. `/admin/`,
`/realms/master/`, the account console, client registration, `/metrics` and `/health` answer 404. The routes of a tunnel
live in the Cloudflare account, so a NetworkPolicy also keeps `cloudflared` from everything but the gateway, DNS and
Cloudflare's port 7844: a wrong route there cannot reach Keycloak directly. For the administration console use
`kubectl exec` with `kcadm.sh`.

**The visitor's address.** Cloudflare puts it in `CF-Connecting-IP`. The gateway writes that one address into
`X-Forwarded-For`, replacing what the visitor sent, and the dashboard trusts one hop (`config.proxyHops` 1 and 1). This
holds only while nothing else reaches the gateway and the web pods, which the NetworkPolicies see to.

**Limits.** Requests over 100 MB are refused, by Cloudflare's free plan and by the gateway.

## Behind an ingress controller instead

Set `ingress.enabled` (or `httpRoute`) in the `dashboard` chart, and leave `config.proxyHops` at 1 for one proxy. The
`dashboard-deps` chart has no Ingress for Keycloak: write your own, publish only the paths that
`dashboard-deps/files/gateway.conf.tpl` lists for the public port, and name the controller in `keycloak.ingressFrom`.

## Public demo

`demo.enabled` in the `dashboard` chart (off by default) adds a nightly CronJob that REPLACES all data with invented
sample data. It is for an installation that holds nothing else: read `deploy/demo/README.md` first.

## Backups

The dumps are in the volume `pg-backups` (`pg_dump -Fc`, seven days). They are on the same machine, so copy them away or
take disk snapshots. `helm uninstall` leaves the volumes in place.

## Check a change

`scripts/chart_check.sh` lints both charts, renders every file in `ci/` and compares the files that are shared with the
Docker Compose installation.
