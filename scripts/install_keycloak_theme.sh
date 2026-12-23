#!/usr/bin/env bash
# LOGIN-01b (user decision D4a, 2026-10-05): install the `secops` login theme (LOGIN-01) into a Keycloak that runs as
# a Kubernetes Deployment, from this repo.
#
#   scripts/install_keycloak_theme.sh --context CTX [--namespace keycloak] [--deployment keycloak]
#                                     [--container keycloak] [--apply]
#
# Without --apply nothing changes: the script builds the JAR, reads the Deployment and the ConfigMap, prints what it
# would do, and has the API server validate both writes (--dry-run=server). With --apply it:
#   1. writes the ConfigMap `secops-keycloak-theme` (the JAR as binaryData) with server-side apply. A client-side apply
#      would copy the whole JAR into the last-applied annotation, over Kubernetes' 256 KiB annotation limit;
#   2. patches the Deployment (strategic merge): the volume merges by name and the mount by mountPath, so a second run
#      adds nothing. The JAR is mounted read-only with subPath at /opt/keycloak/providers/secops-keycloak-theme.jar;
#   3. stamps the pod template with the JAR's SHA-256 (annotation secops-dashboard/keycloak-theme-sha256). A subPath
#      mount never sees a ConfigMap update, so a new JAR has to restart Keycloak and the same JAR must not: the stamp
#      changes exactly when the bytes do;
#   4. waits for the rollout.
#
# It refuses a Deployment whose server starts with --optimized (that image needs `kc.sh build` after the JAR is added,
# which a mount cannot do; bake a derived image instead, docs/keycloak-theme.md), a missing container, and a volume or
# mount of ours that points somewhere else.
#
# The realm settings stay in the admin console (docs/keycloak-theme.md, Install, steps 3-5): Login theme = secops,
# Display name, Internationalization. Until Login theme is set, the realm keeps the pages it shows today.
#
# Exit: 0 done (or the dry run is valid), 1 refused or failed, 2 usage. KUBECTL overrides the kubectl binary (tests).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KUBECTL="${KUBECTL:-kubectl}"
CONFIGMAP='secops-keycloak-theme'
JAR_NAME='secops-keycloak-theme.jar'
MOUNT_PATH="/opt/keycloak/providers/$JAR_NAME"
STAMP='secops-dashboard/keycloak-theme-sha256'
FIELD_MANAGER='secops-theme-install'
# A ConfigMap holds at most 1 MiB, base64 included (4/3 of the JAR): stay well under it.
MAX_JAR_BYTES=700000

CONTEXT='' NAMESPACE='keycloak' DEPLOYMENT='keycloak' CONTAINER='keycloak' APPLY=0

usage() {
  echo "usage: $0 --context CTX [--namespace keycloak] [--deployment keycloak] [--container keycloak] [--apply]" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --context|--namespace|--deployment|--container)
      [ $# -ge 2 ] && [ -n "$2" ] || usage
      case "$1" in
        --context) CONTEXT="$2" ;;
        --namespace) NAMESPACE="$2" ;;
        --deployment) DEPLOYMENT="$2" ;;
        --container) CONTAINER="$2" ;;
      esac
      shift 2 ;;
    --apply) APPLY=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
[ -n "$CONTEXT" ] || { echo "--context is required: the kube context of the cluster Keycloak runs in" >&2; usage; }

k() { "$KUBECTL" --context "$CONTEXT" -n "$NAMESPACE" "$@"; }
fail() { echo "install_keycloak_theme: $*" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. The JAR, built from this checkout (byte-identical for the same sources).
bash "$ROOT/scripts/build_keycloak_theme.sh" "$WORK/build" >/dev/null
JAR="$WORK/build/$JAR_NAME"
[ -f "$JAR" ] || fail "the build did not produce $JAR_NAME"

# 2. What the cluster holds now.
k get deployment "$DEPLOYMENT" -o json >"$WORK/deployment.json" 2>"$WORK/err" \
  || fail "cannot read deployment/$DEPLOYMENT in $NAMESPACE: $(tr '\n' ' ' <"$WORK/err")"
if k get configmap "$CONFIGMAP" -o json >"$WORK/configmap.json" 2>"$WORK/err"; then
  :
elif grep -qi 'notfound\|not found' "$WORK/err"; then
  echo '{}' >"$WORK/configmap.json"
else
  fail "cannot read configmap/$CONFIGMAP in $NAMESPACE: $(tr '\n' ' ' <"$WORK/err")"
fi

# 3. The plan, the ConfigMap manifest and the Deployment patch (python3, standard library only).
python3 - "$WORK" "$JAR" "$CONFIGMAP" "$JAR_NAME" "$MOUNT_PATH" "$STAMP" "$CONTAINER" "$MAX_JAR_BYTES" "$NAMESPACE" <<'PY'
import base64
import hashlib
import json
import sys
from pathlib import Path

work, jar, configmap, jar_name, mount_path, stamp, container_name, max_bytes, namespace = sys.argv[1:]
work = Path(work)
data = Path(jar).read_bytes()
sha = hashlib.sha256(data).hexdigest()
volume_name = configmap
problems, plan = [], []

if len(data) > int(max_bytes):
    problems.append(f'the JAR is {len(data)} bytes, over the {max_bytes} a ConfigMap can carry; bake a derived image '
                    'instead (docs/keycloak-theme.md)')

deployment = json.loads((work / 'deployment.json').read_text())
template = deployment.get('spec', {}).get('template', {})
pod = template.get('spec', {})
containers = pod.get('containers') or []
container = next((c for c in containers if c.get('name') == container_name), None)
if container is None:
    problems.append(f'container {container_name!r} not found (containers: '
                    f'{", ".join(c.get("name", "?") for c in containers) or "none"})')
else:
    words = [str(w) for w in (container.get('command') or []) + (container.get('args') or [])]
    if any('--optimized' in w for w in words):
        problems.append('the server starts with --optimized: a mounted JAR is not built in; bake a derived image '
                        'with `kc.sh build` instead (docs/keycloak-theme.md)')

volume = next((v for v in pod.get('volumes') or [] if v.get('name') == volume_name), None)
if volume is not None and (volume.get('configMap') or {}).get('name') != configmap:
    problems.append(f'a volume named {volume_name!r} exists and is not the ConfigMap {configmap!r}')
mount = None
if container is not None:
    mount = next((m for m in container.get('volumeMounts') or [] if m.get('mountPath') == mount_path), None)
    if mount is not None and (mount.get('name') != volume_name or mount.get('subPath') != jar_name):
        problems.append(f'{mount_path} is already mounted from {mount.get("name")!r}')

current_stamp = (template.get('metadata', {}).get('annotations') or {}).get(stamp, '')
cm = json.loads((work / 'configmap.json').read_text())
cm_bytes = None
if cm:
    encoded = (cm.get('binaryData') or {}).get(jar_name)
    cm_bytes = base64.b64decode(encoded) if encoded else None
cm_sha = hashlib.sha256(cm_bytes).hexdigest() if cm_bytes is not None else ''

plan.append(f'JAR: {len(data)} bytes, sha256 {sha}')
if not cm:
    plan.append(f'ConfigMap {configmap}: absent -> create')
elif cm_sha == sha:
    plan.append(f'ConfigMap {configmap}: holds this JAR -> unchanged')
else:
    plan.append(f'ConfigMap {configmap}: holds {cm_sha or "no JAR"} -> update')
mounted = volume is not None and mount is not None
plan.append(f'Deployment volume and mount: {"present -> unchanged" if mounted else "absent -> add"}')
restart = current_stamp != sha or not mounted
plan.append(f'Pod template stamp: {current_stamp or "none"} -> {sha}'
            + (f' => Keycloak restarts (rolling, {deployment.get("spec", {}).get("replicas", 1)} replica(s))'
               if restart else ' => unchanged, no restart'))

manifest = {'apiVersion': 'v1', 'kind': 'ConfigMap',
            'metadata': {'name': configmap, 'namespace': namespace,
                         'labels': {'app.kubernetes.io/part-of': 'secops-dashboard',
                                    'app.kubernetes.io/component': 'keycloak-theme'}},
            'binaryData': {jar_name: base64.b64encode(data).decode('ascii')}}
patch = {'spec': {'template': {
    'metadata': {'annotations': {stamp: sha}},
    'spec': {'volumes': [{'name': volume_name, 'configMap': {'name': configmap}}],
             'containers': [{'name': container_name,
                             'volumeMounts': [{'name': volume_name, 'mountPath': mount_path, 'subPath': jar_name,
                                               'readOnly': True}]}]}}}}

(work / 'configmap.manifest.json').write_text(json.dumps(manifest))
(work / 'patch.json').write_text(json.dumps(patch, separators=(',', ':')))
(work / 'plan.txt').write_text('\n'.join(plan) + '\n')
(work / 'problems.txt').write_text('\n'.join(problems) + ('\n' if problems else ''))
(work / 'needs_configmap').write_text('1' if cm_sha != sha else '0')
(work / 'needs_patch').write_text('1' if restart else '0')
PY

echo "Keycloak theme install: context $CONTEXT, namespace $NAMESPACE, deployment $DEPLOYMENT, container $CONTAINER"
sed 's/^/  /' "$WORK/plan.txt"
if [ -s "$WORK/problems.txt" ]; then
  echo "Refused:" >&2
  sed 's/^/  /' "$WORK/problems.txt" >&2
  exit 1
fi

NEEDS_CONFIGMAP="$(cat "$WORK/needs_configmap")"
NEEDS_PATCH="$(cat "$WORK/needs_patch")"
PATCH="$(cat "$WORK/patch.json")"
apply_configmap() {
  k apply --server-side --force-conflicts --field-manager="$FIELD_MANAGER" "$@" -f "$WORK/configmap.manifest.json"
}
patch_deployment() {
  k patch deployment "$DEPLOYMENT" --type=strategic -p "$PATCH" "$@"
}

if [ "$APPLY" -ne 1 ]; then
  # The API server validates both writes and changes nothing.
  [ "$NEEDS_CONFIGMAP" = 1 ] && apply_configmap --dry-run=server >/dev/null
  [ "$NEEDS_PATCH" = 1 ] && patch_deployment --dry-run=server -o name >/dev/null
  echo "Dry run: valid, nothing changed. Run again with --apply to install."
  exit 0
fi

[ "$NEEDS_CONFIGMAP" = 1 ] && apply_configmap
if [ "$NEEDS_PATCH" = 1 ]; then
  patch_deployment
  k rollout status "deployment/$DEPLOYMENT" --timeout=600s
fi
echo "Installed. Next, in the admin console of the realm (docs/keycloak-theme.md, Install, steps 3-5):"
echo "  Realm settings > Themes > Login theme = secops; General > Display name; Localization > Internationalization on."
