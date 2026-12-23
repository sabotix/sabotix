#!/usr/bin/env bash
# SITE-01: check the Helm charts under charts/ without a cluster.
#
#   scripts/chart_check.sh
#
# Lints both charts, renders each values file of charts/*/ci/ and checks what must hold in the output. The values schemas are
# applied by helm itself in both steps. With kubeconform on the PATH the output is also checked against the Kubernetes API
# schemas (it downloads them). Rules that need no helm are in tests/test_site_01_charts_static.py.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
fail() { echo "chart_check: $*" >&2; exit 1; }
# expect_error TEXT ARGS...: rendering must stop with TEXT.
expect_error() {
  local text=$1 err; shift
  if err=$(helm template x "$@" 2>&1 >/dev/null); then fail "rendered, but should have been refused: $*"; fi
  grep -qF -- "$text" <<<"$err" || fail "refused with another message than '$text': $err"
}

for chart in dashboard dashboard-deps; do
  for values in "$ROOT/charts/$chart"/ci/*.yaml; do
    name="$chart/$(basename "$values")"
    helm lint --strict --quiet "$ROOT/charts/$chart" -f "$values"
    helm template "$chart" "$ROOT/charts/$chart" -n "$chart" -f "$values" > "$OUT/r.yaml"
    grep -q '^kind: Secret$' "$OUT/r.yaml" && fail "$name writes a Secret"
    grep -qE 'image: .*:latest' "$OUT/r.yaml" && fail "$name runs a floating image"
    [ "$(grep -c 'allowPrivilegeEscalation: false' "$OUT/r.yaml")" -eq "$(grep -cE '^ +image: ' "$OUT/r.yaml")" ] \
      || fail "$name has a container without the restricted security context"
    if command -v kubeconform >/dev/null; then
      kubeconform -strict -summary -skip HTTPRoute "$OUT/r.yaml"
    fi
    echo "ok $name ($(grep -c '^kind: ' "$OUT/r.yaml") objects)"
  done
done

D="$ROOT/charts/dashboard"; DV="$D/ci/minimal-values.yaml"
P="$ROOT/charts/dashboard-deps"; PV="$P/ci/tunnel-values.yaml"
expect_error "image.repository is required" "$D" -f "$DV" --set image.repository=
expect_error "config.dashboardUrl is required" "$D" -f "$DV" --set config.dashboardUrl=
expect_error "extraEnv" "$D" -f "$DV" --set config.extraEnv.FLASK_SECRET_KEY=x
expect_error "networkPolicy.ingressFrom is required" "$D" -f "$DV" --set networkPolicy.enabled=true
expect_error "httpRoute.parentRefs is required" "$D" -f "$DV" --set httpRoute.enabled=true
expect_error "keycloak.url is required" "$P" --set dashboard.url=https://dashboard.example.com --set keycloak.image=registry.example.com/keycloak:0.9.19
expect_error "keycloak.image is required" "$P" -f "$PV" --set keycloak.image=
expect_error "keycloak.image" "$P" -f "$PV" --set keycloak.image=registry.example.com/keycloak
expect_error "tunnel.internalClusterIP is required" "$P" -f "$PV" --set tunnel.internalClusterIP=
expect_error "tunnel" "$P" -f "$PV" --set tunnel.token=x
# The tunnel is off unless it is asked for.
helm template x "$P" -f "$P/ci/minimal-values.yaml" | grep -q cloudflared && fail "the tunnel is on by default"
expect_error "demo.database is required" "$D" -f "$D/ci/demo-values.yaml" --set demo.database=
# The demo's reset wipes a database: it is off unless asked for, and only its own pod may run it.
helm template x "$D" -f "$DV" | grep -q DEMO_SEED && fail "the demo reset is on by default"
[ "$(helm template x "$D" -f "$D/ci/demo-values.yaml" | grep -c 'name: DEMO_SEED_ENABLED')" -eq 1 ] \
  || fail "DEMO_SEED_ENABLED is given to more than the reset"
echo "ok refusals"
