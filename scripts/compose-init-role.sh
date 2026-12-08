#!/bin/sh
# Runs once on first start of the compose postgres container: creates the
# application role the API connects as (not owner, not superuser, no BYPASSRLS).
# The password goes through a psql variable (quoted by psql), never string-spliced.
set -eu
psql -v ON_ERROR_STOP=1 -v app_password="$APP_DB_PASSWORD" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
create role haki_app login nosuperuser nobypassrls noinherit password :'app_password';
SQL
