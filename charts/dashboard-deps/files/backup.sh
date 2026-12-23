#!/bin/sh
# Dumps both databases to /backups and keeps seven days. A failed dump leaves no file with a final name, and nothing old
# is removed unless both dumps of this run succeeded.
set -eu
umask 077
PGPASSWORD=$(cat /run/dashboard-secrets/superuser-password)
export PGPASSWORD
# A new pod may be refused for its first seconds: some network plugins (k3s's own) add it to a NetworkPolicy only then.
i=0
until pg_isready -q -h postgresql -U postgres; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || { echo "the database does not answer" >&2; exit 1; }
  sleep 2
done
stamp=$(date -u +%Y%m%dT%H%M%SZ)
for db in dashboard keycloak; do
  pg_dump -h postgresql -U postgres -Fc -f "/backups/.$db.new" "$db"
  mv "/backups/.$db.new" "/backups/$db-$stamp.dump"
done
find /backups -maxdepth 1 -name '*.dump' -mtime +6 -exec rm -f {} +
ls -l /backups
