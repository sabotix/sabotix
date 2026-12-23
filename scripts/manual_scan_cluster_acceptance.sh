#!/bin/sh
set -eu

PROFILE="${MANUAL_SCAN_MINIKUBE_PROFILE:-mscan}"
CONTEXT="${MANUAL_SCAN_KUBE_CONTEXT:-$PROFILE}"
NAMESPACE="${MANUAL_SCAN_NAMESPACE:-scan-runner}"
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
KUBECTL="kubectl --context $CONTEXT"
ACCEPT_JOB="manual-scan-isolation-acceptance"
DEADLINE_JOB="manual-scan-deadline-acceptance"
CURL_IMAGE="curlimages/curl@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"

cleanup() {
  $KUBECTL -n "$NAMESPACE" delete job "$ACCEPT_JOB" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  $KUBECTL -n "$NAMESPACE" delete job "$DEADLINE_JOB" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

$KUBECTL apply -f "$ROOT_DIR/.k8s/manual-scan-runner.yaml" >/dev/null
$KUBECTL apply -f "$ROOT_DIR/.k8s/manual-scan-runner-admission.yaml" >/dev/null
if [ "$PROFILE" = "mscan" ]; then
  $KUBECTL apply -f "$ROOT_DIR/.k8s/manual-scan-runner-minikube.yaml" >/dev/null
fi

test "$($KUBECTL auth can-i --as=system:serviceaccount:$NAMESPACE:dd-dashboard create jobs -n "$NAMESPACE")" = yes
test "$($KUBECTL auth can-i --as=system:serviceaccount:$NAMESPACE:dd-dashboard delete secrets -n "$NAMESPACE")" = yes
test "$($KUBECTL auth can-i --as=system:serviceaccount:$NAMESPACE:scan-runner get secrets -n "$NAMESPACE")" = no
test "$($KUBECTL auth can-i --as=system:serviceaccount:$NAMESPACE:scan-runner list pods -n "$NAMESPACE")" = no

admission_ready=false
attempt=0
while [ "$attempt" -lt 10 ]; do
  attempt=$((attempt + 1))
  if ! cat <<EOF | $KUBECTL create --dry-run=server -f - >/dev/null 2>&1
apiVersion: batch/v1
kind: Job
metadata:
  name: manual-scan-mutable-image-rejection
  namespace: $NAMESPACE
  labels: {app.kubernetes.io/component: scan-runner}
spec:
  template:
    metadata:
      labels: {app.kubernetes.io/component: scan-runner}
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      containers:
        - name: rejected
          image: curlimages/curl:latest
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities: {drop: ["ALL"]}
EOF
  then
    admission_ready=true
    break
  fi
  sleep 1
done
if [ "$admission_ready" != true ]; then
  echo "mutable image unexpectedly passed admission after 10 attempts" >&2
  exit 1
fi

# automountServiceAccountToken=false alone is not sufficient: a Job author can
# otherwise select the dispatcher SA and mount a projected token explicitly.
if cat <<EOF | $KUBECTL create --dry-run=server -f - >/dev/null 2>&1
apiVersion: batch/v1
kind: Job
metadata:
  name: manual-scan-token-remount-rejection
  namespace: $NAMESPACE
  labels: {app.kubernetes.io/component: scan-runner}
spec:
  template:
    metadata:
      labels: {app.kubernetes.io/component: scan-runner}
    spec:
      restartPolicy: Never
      serviceAccountName: dd-dashboard
      automountServiceAccountToken: false
      volumes:
        - name: api-token
          projected:
            sources:
              - serviceAccountToken: {path: token}
      containers:
        - name: rejected
          image: $CURL_IMAGE
          volumeMounts:
            - {name: api-token, mountPath: /var/run/reintroduced-token}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities: {drop: ["ALL"]}
EOF
then
  echo "projected service-account token unexpectedly passed admission" >&2
  exit 1
fi

cleanup
cat <<EOF | $KUBECTL apply -f - >/dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: $ACCEPT_JOB
  namespace: $NAMESPACE
  labels:
    app.kubernetes.io/managed-by: secops-center
    app.kubernetes.io/component: scan-runner
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 90
  template:
    metadata:
      labels:
        app.kubernetes.io/managed-by: secops-center
        app.kubernetes.io/component: scan-runner
    spec:
      restartPolicy: Never
      serviceAccountName: scan-runner
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: isolation-check
          image: $CURL_IMAGE
          command: ["sh", "-ec"]
          args:
            - |
              test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token
              curl --fail --silent --show-error --max-time 15 https://example.com/ >/dev/null
              if curl --silent --max-time 3 http://169.254.169.254/ >/dev/null 2>&1; then
                echo "cloud metadata endpoint was reachable" >&2
                exit 1
              fi
              if curl --insecure --silent --max-time 3 "https://\${KUBERNETES_SERVICE_HOST}:\${KUBERNETES_SERVICE_PORT}/version" >/dev/null 2>&1; then
                echo "Kubernetes API endpoint was reachable" >&2
                exit 1
              fi
              echo "manual scan isolation acceptance passed"
          securityContext:
            allowPrivilegeEscalation: false
            privileged: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 65532
            runAsGroup: 65532
            capabilities: {drop: ["ALL"]}
            seccompProfile: {type: RuntimeDefault}
          resources:
            requests: {cpu: 10m, memory: 16Mi}
            limits: {cpu: 100m, memory: 64Mi}
EOF

attempt=0
while [ "$attempt" -lt 100 ]; do
  attempt=$((attempt + 1))
  complete=$($KUBECTL -n "$NAMESPACE" get job "$ACCEPT_JOB" \
    -o jsonpath='{.status.conditions[?(@.type=="Complete")].status}')
  failed=$($KUBECTL -n "$NAMESPACE" get job "$ACCEPT_JOB" \
    -o jsonpath='{.status.conditions[?(@.type=="Failed")].status}')
  if [ "$complete" = True ]; then
    break
  fi
  if [ "$failed" = True ]; then
    $KUBECTL -n "$NAMESPACE" logs "job/$ACCEPT_JOB" >&2 || true
    echo "isolation acceptance Job failed" >&2
    exit 1
  fi
  sleep 1
done
test "$complete" = True
$KUBECTL -n "$NAMESPACE" logs "job/$ACCEPT_JOB"

cat <<EOF | $KUBECTL apply -f - >/dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: $DEADLINE_JOB
  namespace: $NAMESPACE
  labels:
    app.kubernetes.io/managed-by: secops-center
    app.kubernetes.io/component: scan-runner
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 5
  template:
    metadata:
      labels:
        app.kubernetes.io/managed-by: secops-center
        app.kubernetes.io/component: scan-runner
    spec:
      restartPolicy: Never
      serviceAccountName: scan-runner
      automountServiceAccountToken: false
      containers:
        - name: deadline-check
          image: $CURL_IMAGE
          command: ["sh", "-ec"]
          args: ["sleep 60"]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities: {drop: ["ALL"]}
            seccompProfile: {type: RuntimeDefault}
          resources:
            requests: {cpu: 10m, memory: 16Mi}
            limits: {cpu: 100m, memory: 64Mi}
EOF

$KUBECTL -n "$NAMESPACE" wait --for=condition=failed "job/$DEADLINE_JOB" --timeout=30s >/dev/null
reason=$($KUBECTL -n "$NAMESPACE" get job "$DEADLINE_JOB" -o jsonpath='{.status.conditions[?(@.type=="Failed")].reason}')
test "$reason" = DeadlineExceeded
echo "RBAC, admission, deadline, DNS/public HTTPS, API-token and private-network isolation passed."
