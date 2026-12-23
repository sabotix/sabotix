#!/bin/sh
# COMPOSE-01: the two databases of the Compose installation. POSIX sh (the postgres image has dash and bash; nothing here
# needs bash).
#
# The official postgres image runs this once, as the `postgres` user, when the data directory is empty, from
# /docker-entrypoint-initdb.d (the `pg-init` volume, where `init` copied it; the file is executable, so the image runs it as
# its own process and `set -eu` does not leak into the image's entrypoint). It makes:
#   * the role `dashboard` and the database `dashboard` it owns: the application's role, not a superuser;
#   * the role `keycloak` and the database `keycloak` it owns: Keycloak's.
# Neither role can connect to the other's database, and neither has a privilege beyond its own database: no superuser,
# no CREATEDB, no CREATEROLE, no replication, no row-level-security bypass. The server's own superuser (`postgres`)
# keeps the password the image was started with.
#
# The role passwords are read by psql from the files `init` wrote (the postgres service sees only its own directory of
# the secrets volume), so they are not in this script, in an environment variable or on a command line.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
\set dashboard_password `cat /run/dashboard-secrets/dashboard-password`
\set keycloak_password `cat /run/dashboard-secrets/keycloak-password`

CREATE ROLE dashboard LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'dashboard_password';
CREATE ROLE keycloak LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'keycloak_password';

CREATE DATABASE dashboard OWNER dashboard;
CREATE DATABASE keycloak OWNER keycloak;

REVOKE ALL ON DATABASE dashboard FROM PUBLIC;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
SQL
