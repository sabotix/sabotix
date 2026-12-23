#!/bin/sh
# Gives the dashboard's client the client scope `kc-admin-api`. It is in the product's Keycloak image as
# /opt/keycloak/bin/dashboard-admin-scope.sh, and the `keycloak-upgrade` service of the Docker Compose installation runs it
# on every start.
#
# Since 26.8.2 Keycloak answers 401 on its admin interface unless the client has that scope, and the dashboard creates
# accounts and reads groups there. A new installation gets the scope from the realm file. A realm made by an older version
# is not imported again, and Keycloak's own upgrade gives the scope to its own clients only.
#
# It first asks as the dashboard does, with the dashboard's own client; an answer means there is nothing to do, and that is
# every start but the first one after such an upgrade. Only then does it sign in as Keycloak's administrator `temp-admin`
# with the password `init` made. When that account is gone, or has another password or a second factor, it changes nothing
# and prints what to do by hand. It exits 0 in every case: sign-in works without the scope.
#
# From the environment: KEYCLOAK_SERVER (address inside the network), DASHBOARD_CLIENT_SECRET, KC_BOOTSTRAP_ADMIN_USERNAME,
# KC_BOOTSTRAP_ADMIN_PASSWORD. The values never appear in an argument list.
set -eu
umask 077

REALM=dashboard
CLIENT=dashboard
SCOPE=kc-admin-api
DIR=$(mktemp -d /tmp/admin-scope.XXXXXX)
trap 'rm -rf "$DIR"' EXIT

# kc NAME ARGS...: kcadm with its session in a file of its own (NAME). What it prints to standard error is dropped: a
# refusal is an expected answer here.
kc() {
  session=$1
  shift
  /opt/keycloak/bin/kcadm.sh "$@" --config "$DIR/$session" 2>/dev/null
}

dashboard_may_read() {
  KC_CLI_CLIENT_SECRET=$DASHBOARD_CLIENT_SECRET \
    kc "$1" config credentials --server "$KEYCLOAK_SERVER" --realm "$REALM" --client "$CLIENT" >/dev/null || return 1
  kc "$1" get users/count -r "$REALM" >/dev/null
}

by_hand() {
  cat >&2 <<TEXT
admin-scope: $1
admin-scope: people can sign in, but the dashboard cannot create accounts or read groups until its client has the client
admin-scope: scope $SCOPE. Add it once in Keycloak's admin console: realm $REALM, Clients, $CLIENT, Client scopes,
admin-scope: Add client scope, $SCOPE, Add as Default.
TEXT
  exit 0
}

if dashboard_may_read before; then
  echo "admin-scope: the dashboard's client can use Keycloak's admin interface; nothing to do"
  exit 0
fi

KC_CLI_PASSWORD=$KC_BOOTSTRAP_ADMIN_PASSWORD \
  kc admin config credentials --server "$KEYCLOAK_SERVER" --realm master --user "$KC_BOOTSTRAP_ADMIN_USERNAME" >/dev/null \
  || by_hand "could not sign in to Keycloak as $KC_BOOTSTRAP_ADMIN_USERNAME."
client_id=$(kc admin get clients -r "$REALM" -q "clientId=$CLIENT" --fields id --format csv --noquotes) || client_id=
scope_id=$(kc admin get client-scopes -r "$REALM" --fields id,name --format csv --noquotes | sed -n "s/,$SCOPE\$//p") || scope_id=
if [ -z "$client_id" ] || [ -z "$scope_id" ]; then
  by_hand "the realm $REALM has no client $CLIENT or no client scope $SCOPE."
fi
# Adding it a second time changes nothing.
kc admin update "clients/$client_id/default-client-scopes/$scope_id" -r "$REALM" >/dev/null \
  || by_hand "Keycloak refused the change."
dashboard_may_read after || by_hand "the scope was added, but Keycloak still refuses the dashboard's client."
echo "admin-scope: the dashboard's client now has the client scope $SCOPE"
