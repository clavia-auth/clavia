#!/bin/sh
# Clavia's application role (docs/design/multi-tenancy.md §3), made once when the database is first
# initialised: the PostgreSQL image runs /docker-entrypoint-initdb.d/* on an empty data directory only.
#
# Clavia connects as this role (CLAVIA_DATABASE_URL), never as the owner of the tables, which the image's
# POSTGRES_USER is: row-level security binds neither a superuser, nor a BYPASSRLS role, nor a table's
# owner, and Clavia refuses to work as one. `bin/clavia db:migrate` grants it what it needs.
#
# A database initialised before this script existed does not run it: create the role with the SQL of
# docs/PRODUCTION.md ("The application's database role").
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v app_user="${CLAVIA_POSTGRES_APP_USER:-clavia_app}" \
    -v app_password="${CLAVIA_POSTGRES_APP_PASSWORD:?set CLAVIA_POSTGRES_APP_PASSWORD}" <<'SQL'
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
SQL
