#!/bin/sh
# COMPOSE-01: the `init` service of the Docker Compose installation. POSIX sh: the application image (a Debian Python
# image) has dash as /bin/sh and no bash is needed. It runs as root with no network, from the application image
# (/app/deploy/compose/init/init.sh).
#
#   init.sh run              (the default) make what is missing, rewrite the derived files, copy the support files
#   init.sh show             print the generated passwords a person needs to read
#   init.sh export-secrets   write a tar of the raw secret values to standard output (use `run --rm -T`)
#   init.sh import-secrets   read that tar from standard input (use `run --rm -T`) into an installation that has no raw
#                            values yet; it refuses when any exists and when the tar holds any file but the eight
#                            required ones and the settings encryption key (a tar of an older installation has eight)
#
# This script is the only writer of the `secrets` volume. Layout, under /run/dashboard-secrets:
#
#   raw/<name>           the generated values: root only, written once and never changed or removed by this script.
#                        A second `up` finds them and keeps them, which is what keeps the database passwords, the
#                        session key and the sign-in client secret the same for the life of the installation.
#   postgres/            the three files the postgres service reads (the server's superuser password, the application
#                        role's and Keycloak's)
#   app/env              what web and scheduler load into their environment before they start
#   keycloak/env         what keycloak loads into its environment before it starts: its database password, its own
#                        administrator's, and the two values the realm import fills in (the client secret, the first
#                        administrator's temporary password)
#   valkey/              valkey.conf (and the bare password the health check reads)
#
# Each directory belongs to the user its service runs as and is readable only by it, and each service mounts only its
# own directory. The derived files are written again on every run from the raw values, so a first start that was cut
# short leaves nothing half made. Every value is 64 lower-case hexadecimal characters, so none needs quoting or
# URL-escaping. Nothing here prints a secret except `show` and `export-secrets`, which exist to.
#
# The settings encryption key (SEC-24) is the ninth raw value, `raw/settings-encryption-key`, and is written to app/env as
# SETTINGS_ENCRYPTION_KEY, which only web and scheduler load. It is made like the others and never changed afterwards. It
# is not in RAW_NAMES because an installation that started before it existed, and a tar that `export-secrets` wrote then,
# have eight values: `run` makes the missing ninth, and `import-secrets` accepts a tar with or without it. Losing the
# `secrets` volume loses the key and with it every secret setting sealed under it; `export-secrets` carries it.
#
# The user ids are those the images fix: the application image (.docker/Dockerfile, USER 10001), the official postgres
# and valkey images (Dockerfile: `useradd --uid 999` for `postgres`, `useradd -u 999` for `valkey`) and Keycloak's
# (`USER 1000` in its image's configuration, group 0).
#
# Besides the secrets, `init` copies Keycloak's realm file out of the image into Keycloak's volume
# (keycloak/dashboard-realm.json, imported on Keycloak's first start, skipped once the realm exists). It holds no secret.
# The sign-in theme is inside the Keycloak image (.docker/keycloak.Dockerfile).
set -eu
umask 077

S=/run/dashboard-secrets
PGINIT=/run/pg-init
KC_IMPORT=/run/keycloak-import
RUNNER_SECRETS=/run/runner-secrets
UID_APP=10001
UID_POSTGRES=999
UID_VALKEY=999
UID_KEYCLOAK=1000

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SUPPORT=$(dirname -- "$HERE")

RAW_NAMES="postgres-superuser-password dashboard-db-password keycloak-db-password flask-secret-key keycloak-client-secret valkey-password first-admin-password keycloak-admin-password"
# Made when missing, but not required in a tar that is imported (SEC-24: an installation older than the key has none).
OPTIONAL_RAW_NAMES="settings-encryption-key"

die() {
  echo "init: $*" >&2
  exit 1
}

# put DEST UID MODE: the standard input becomes the file, owned by UID:UID, replaced in one step.
put() {
  dest=$1
  owner=$2
  mode=$3
  cat > "$dest.new"
  chmod "$mode" "$dest.new"
  chown "$owner:$owner" "$dest.new"
  mv -f "$dest.new" "$dest"
}

# dir PATH UID MODE
dir() {
  mkdir -p "$1"
  chmod "$3" "$1"
  chown "$2:$2" "$1"
}

hexsecret() {
  head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n'
}

# raw NAME: make the value when there is none; an existing value is never touched.
raw() {
  f="$S/raw/$1"
  if [ -s "$f" ]; then
    chmod 0400 "$f"
    return 0
  fi
  v=$(hexsecret)
  [ "${#v}" -eq 64 ] || die "could not read random bytes from /dev/urandom"
  printf '%s' "$v" | put "$f" 0 0400
}

val() {
  cat "$S/raw/$1"
}

generate() {
  dir "$S" 0 0755
  dir "$S/raw" 0 0700
  for name in $RAW_NAMES $OPTIONAL_RAW_NAMES; do
    raw "$name"
  done

  pg_super=$(val postgres-superuser-password)
  pg_dashboard=$(val dashboard-db-password)
  pg_keycloak=$(val keycloak-db-password)
  flask_key=$(val flask-secret-key)
  valkey_pw=$(val valkey-password)
  kc_client_secret=$(val keycloak-client-secret)
  kc_admin=$(val keycloak-admin-password)
  first_admin=$(val first-admin-password)
  settings_key=$(val settings-encryption-key)

  dir "$S/postgres" "$UID_POSTGRES" 0500
  printf '%s' "$pg_super" | put "$S/postgres/superuser-password" "$UID_POSTGRES" 0400
  printf '%s' "$pg_dashboard" | put "$S/postgres/dashboard-password" "$UID_POSTGRES" 0400
  printf '%s' "$pg_keycloak" | put "$S/postgres/keycloak-password" "$UID_POSTGRES" 0400

  dir "$S/valkey" "$UID_VALKEY" 0500
  printf '%s' "$valkey_pw" | put "$S/valkey/password" "$UID_VALKEY" 0400
  put "$S/valkey/valkey.conf" "$UID_VALKEY" 0400 <<VALKEY
requirepass $valkey_pw
save ""
appendonly no
VALKEY

  dir "$S/app" "$UID_APP" 0500
  # app/env begin (the static test reads the names between these two lines)
  put "$S/app/env" "$UID_APP" 0400 <<APPENV
DATABASE_URL='postgresql://dashboard:$pg_dashboard@postgres:5432/dashboard'
FLASK_SECRET_KEY='$flask_key'
VALKEY_URL='redis://:$valkey_pw@valkey:6379/0'
KEYCLOAK_CLIENT_SECRET='$kc_client_secret'
SETTINGS_ENCRYPTION_KEY='$settings_key'
APPENV
  # app/env end

  # Keycloak reads KC_* itself; the realm file names the other two as ${...} placeholders, filled in at the import.
  dir "$S/keycloak" "$UID_KEYCLOAK" 0500
  # keycloak/env begin (the static test reads the names between these two lines)
  put "$S/keycloak/env" "$UID_KEYCLOAK" 0400 <<KCENV
KC_DB_PASSWORD='$pg_keycloak'
KC_BOOTSTRAP_ADMIN_PASSWORD='$kc_admin'
DASHBOARD_CLIENT_SECRET='$kc_client_secret'
FIRST_ADMIN_PASSWORD='$first_admin'
KCENV
  # keycloak/env end

  dir "$KC_IMPORT" 0 0755
  put "$KC_IMPORT/dashboard-realm.json" 0 0444 < "$SUPPORT/keycloak/dashboard-realm.json"

  # The set-up script the postgres image runs on an empty data directory. Executable: the image then runs it as its own
  # process instead of sourcing it into its entrypoint.
  dir "$PGINIT" 0 0755
  put "$PGINIT/10-databases.sh" 0 0555 < "$SUPPORT/postgres/10-databases.sh"

  # Where `runner-init` writes the scan runner's token file. It runs as the application's user, and a new named volume is
  # owned by root, so the directory is handed over here. Nothing is written into it: the token is made by the application
  # (`flask scan-runner create`) and an existing file is left alone.
  dir "$RUNNER_SECRETS" "$UID_APP" 0700
}

show() {
  [ -s "$S/raw/first-admin-password" ] || die "nothing generated yet: run 'docker compose up -d' first"
  echo "First administrator (user name: admin), temporary password: $(val first-admin-password)"
  echo "Keycloak administrator (user name: temp-admin, realm master), temporary password: $(val keycloak-admin-password)"
}

export_secrets() {
  [ -d "$S/raw" ] || die "nothing generated yet: run 'docker compose up -d' first"
  tar -C "$S" -cf - raw
}

# import_secrets: the other half of a move to a new installation (a restore). The raw values of the old installation go
# into this one's `secrets` volume before its first start, so that `run` derives every file from them and the database
# passwords match the ones in the restored dump. It never overwrites: it refuses when any raw value exists. It accepts
# nothing but the tar `export-secrets` writes: the directory `raw` and the regular files named in RAW_NAMES (all eight
# required) and OPTIONAL_RAW_NAMES (the settings encryption key, when the old installation had one), each exactly 64
# lower-case hexadecimal characters; a tenth name is refused. A tar without the key is accepted, and the first `run` makes
# the key. The tar is first read into /tmp, listed and unpacked there; only the
# known names are then copied into the volume, so a path with `/` or `..`, a link or an extra file never reaches it.
import_secrets() {
  [ -t 0 ] && die "import-secrets reads the tar from standard input: docker compose run --rm -T init import-secrets < dashboard-secrets.tar"
  if [ -d "$S/raw" ]; then
    for f in "$S/raw"/* "$S/raw"/.[!.]*; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      die "refused: this installation already has raw secret values (started once, or imported before); nothing was changed. Restore into an installation that was never started: remove it with 'docker compose down -v' first"
    done
  fi
  tmp=$(mktemp -d /tmp/import.XXXXXX) || die "could not make a temporary directory"
  trap 'rm -rf "$tmp"' EXIT
  # At most 1 MiB: the real tar is about 10 KiB, and /tmp is a small memory-backed directory.
  head -c 1048577 > "$tmp/in.tar"
  [ "$(wc -c < "$tmp/in.tar")" -le 1048576 ] || die "refused: the input is larger than 1 MiB, so it is not the file 'export-secrets' writes"
  tar -tf "$tmp/in.tar" > "$tmp/names" 2>/dev/null || die "refused: the input is not a tar file"
  tar -tvf "$tmp/in.tar" 2>/dev/null | cut -c1 > "$tmp/types" || die "refused: the input is not a tar file"
  [ -s "$tmp/names" ] || die "refused: the tar is empty"
  # Only a directory or a regular file: no symbolic link, hard link, device or fifo.
  if grep -q -v -e '^-$' -e '^d$' "$tmp/types"; then
    die "refused: the tar holds something other than regular files (a link or a special file); nothing was changed"
  fi
  # Only the names 'export-secrets' writes.
  allowed="raw raw/"
  for name in $RAW_NAMES $OPTIONAL_RAW_NAMES; do
    allowed="$allowed raw/$name"
  done
  while IFS= read -r entry; do
    case " $allowed " in
      *" $entry "*) ;;
      *) die "refused: the tar holds '$entry', which export-secrets does not write; nothing was changed" ;;
    esac
  done < "$tmp/names"
  [ -z "$(sort "$tmp/names" | uniq -d)" ] || die "refused: the tar names a file twice; nothing was changed"
  mkdir "$tmp/x"
  tar -xf "$tmp/in.tar" -C "$tmp/x" --no-same-owner --no-same-permissions 2>/dev/null || die "refused: the tar could not be unpacked"
  # What was unpacked: the directory raw and only regular files in it, each of the eight required names, and each
  # optional name that is there, with a well-formed value.
  [ -z "$(find "$tmp/x" -mindepth 1 ! -path "$tmp/x/raw" ! -path "$tmp/x/raw/*")" ] || die "refused: the tar holds something outside raw/; nothing was changed"
  [ -z "$(find "$tmp/x/raw" -mindepth 1 ! -type f)" ] || die "refused: the tar holds something other than regular files; nothing was changed"
  for name in $RAW_NAMES $OPTIONAL_RAW_NAMES; do
    f="$tmp/x/raw/$name"
    if [ ! -f "$f" ]; then
      case " $OPTIONAL_RAW_NAMES " in
        *" $name "*) continue ;;
      esac
      die "refused: the tar has no raw/$name (is it the file 'export-secrets' wrote?); nothing was changed"
    fi
    v=$(cat "$f")
    case "$v" in
      *[!0-9a-f]*) die "refused: raw/$name is not 64 lower-case hexadecimal characters; nothing was changed" ;;
    esac
    [ "${#v}" -eq 64 ] || die "refused: raw/$name is not 64 lower-case hexadecimal characters; nothing was changed"
  done
  # All checked: write into a staging directory, then rename it in one step, so a failure leaves no half-filled raw/.
  dir "$S" 0 0755
  rm -rf "$S/raw.new"
  dir "$S/raw.new" 0 0700
  for name in $RAW_NAMES $OPTIONAL_RAW_NAMES; do
    [ -f "$tmp/x/raw/$name" ] || continue
    printf '%s' "$(cat "$tmp/x/raw/$name")" | put "$S/raw.new/$name" 0 0400
  done
  rmdir "$S/raw" 2>/dev/null || true
  mv "$S/raw.new" "$S/raw"
  echo "init: imported the raw secret values; start the installation as usual" >&2
}

case "${1:-run}" in
  run) generate ;;
  show) show ;;
  export-secrets) export_secrets ;;
  import-secrets) import_secrets ;;
  *)
    echo "usage: init.sh [run | show | export-secrets | import-secrets]" >&2
    exit 64
    ;;
esac
