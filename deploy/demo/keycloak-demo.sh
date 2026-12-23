#!/usr/bin/env bash
# The demo's shared account in Keycloak, and the realm settings that keep one visitor from closing it for the others.
# Run once after installing, and again whenever the password changes (safe to repeat). It talks to the cluster your
# kubectl points at.
#
#   VISITOR_EMAIL=visitor@example.com VISITOR_PASSWORD=... ADMIN_PASSWORD_FILE=<file with Keycloak's admin password> \
#     deploy/demo/keycloak-demo.sh
#
# BEFORE running it: the first administrator has signed in and changed the password, and every administrator has set up
# the second factor. This script turns every "required action" of the realm off, because any signed-in person can
# otherwise ask Keycloak for one (`kc_action=UPDATE_PASSWORD`, `CONFIGURE_TOTP`, ...) and change the shared account's
# password or put a second factor on it. To enrol another administrator, turn CONFIGURE_TOTP on, enrol, run this again.
set -euo pipefail

: "${VISITOR_EMAIL:?the e-mail of the shared account}"
: "${VISITOR_PASSWORD:?its password (public: printed on the sign-in page)}"
: "${ADMIN_PASSWORD_FILE:?a file holding the password of the Keycloak administrator}"
ADMIN_USER=${ADMIN_USER:-temp-admin}
NAMESPACE=${NAMESPACE:-dashboard-deps}
REALM=${REALM:-dashboard}

KCADM=/opt/keycloak/bin/kcadm.sh
CONFIG=/tmp/demo-kcadm.config
kc() { kubectl -n "$NAMESPACE" exec -i deploy/keycloak -- "$KCADM" "$@" --config "$CONFIG"; }
cleanup() { kubectl -n "$NAMESPACE" exec deploy/keycloak -- rm -f "$CONFIG" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# The password goes in on standard input, not on a command line.
kubectl -n "$NAMESPACE" exec -i deploy/keycloak -- sh -c \
  "read -r p; $KCADM config credentials --config $CONFIG --server http://localhost:8080 --realm master \
   --user '$ADMIN_USER' --password \"\$p\"" < "$ADMIN_PASSWORD_FILE"

# A lockout of the shared account locks every visitor out: short, never permanent.
kc update "realms/$REALM" -s bruteForceProtected=true -s permanentLockout=false -s failureFactor=100 \
  -s waitIncrementSeconds=30 -s maxFailureWaitSeconds=60 -s minimumQuickLoginWaitSeconds=10 \
  -s resetPasswordAllowed=false -s registrationAllowed=false -s editUsernameAllowed=false

for alias in $(kc get authentication/required-actions -r "$REALM" --fields alias --format csv --noquotes | tr -d '\r'); do
  kc update "authentication/required-actions/$alias" -r "$REALM" -s enabled=false -s defaultAction=false
  echo "required action off: $alias"
done

id=$(kc get users -r "$REALM" -q "username=$VISITOR_EMAIL" -q exact=true --fields id --format csv --noquotes | tr -d '\r')
if [ -z "$id" ]; then
  kc create users -r "$REALM" -s "username=$VISITOR_EMAIL" -s "email=$VISITOR_EMAIL" -s emailVerified=true \
    -s enabled=true -s firstName=Demo -s lastName=Visitor
  id=$(kc get users -r "$REALM" -q "username=$VISITOR_EMAIL" -q exact=true --fields id --format csv --noquotes | tr -d '\r')
fi
kc update "users/$id" -r "$REALM" -s enabled=true -s emailVerified=true -s 'requiredActions=[]'
printf '{"type":"password","temporary":false,"value":"%s"}' "$VISITOR_PASSWORD" \
  | kc update "users/$id/reset-password" -r "$REALM" -f -
# The group that makes it read-only, and no right over its own account.
group=$(kc get group-by-path/manager -r "$REALM" --fields id --format csv --noquotes | tr -d '\r')
kc update "users/$id/groups/$group" -r "$REALM" -n
kc remove-roles -r "$REALM" --uusername "$VISITOR_EMAIL" --rolename "default-roles-$REALM" || true
echo "shared account ready: $VISITOR_EMAIL (read only)"
