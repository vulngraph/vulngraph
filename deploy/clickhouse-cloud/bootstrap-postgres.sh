#!/usr/bin/env bash
# Creates the graph role and database on ClickHouse Managed Postgres (or any
# Postgres whose admin is a superuser). NOT yet verified end to end.
#
# Usage: PG_HOST=<host> PG_ADMIN_PASSWORD_FILE=<path> PG_GRAPH_PASSWORD_FILE=<path> \
#          deploy/clickhouse-cloud/bootstrap-postgres.sh
#
# Needs psql and a client address in the instance's IP allow list. Always the
# direct port, 5432: the pooled port 6432 (PgBouncer, transaction mode) breaks
# migrate's session advisory lock and River's LISTEN/NOTIFY. The admin password
# reaches psql through the environment and the graph password through a psql
# variable read from its file, so neither is on a command line. A missing
# PG_GRAPH_PASSWORD_FILE is created (mode 600) with a generated password.
set -euo pipefail

: "${PG_HOST:?set PG_HOST}"
: "${PG_ADMIN_PASSWORD_FILE:?set PG_ADMIN_PASSWORD_FILE}"
: "${PG_GRAPH_PASSWORD_FILE:?set PG_GRAPH_PASSWORD_FILE}"
admin_user="${PG_ADMIN_USER:-postgres}"
port="${PG_PORT:-5432}"
if [ "$port" = 6432 ]; then
  echo "refusing the pooled port 6432; use 5432" >&2
  exit 1
fi
case $PG_GRAPH_PASSWORD_FILE in
  *[!A-Za-z0-9/._-]*) echo "PG_GRAPH_PASSWORD_FILE: use a path of A-Z a-z 0-9 / . _ -" >&2; exit 1 ;;
esac
command -v psql >/dev/null || { echo "psql is not on PATH" >&2; exit 1; }

umask 077
if [ ! -e "$PG_GRAPH_PASSWORD_FILE" ]; then
  printf 'Vg%sZ9' "$(openssl rand -hex 14)" >"$PG_GRAPH_PASSWORD_FILE"
  chmod 600 "$PG_GRAPH_PASSWORD_FILE"
  echo "created password file $PG_GRAPH_PASSWORD_FILE" >&2
fi

PGPASSWORD=$(cat "$PG_ADMIN_PASSWORD_FILE")
export PGPASSWORD
export PGSSLMODE=require

psql --host "$PG_HOST" --port "$port" --username "$admin_user" --dbname postgres \
  --no-psqlrc --set ON_ERROR_STOP=1 --quiet <<SQL
\\set graphpw \`cat $PG_GRAPH_PASSWORD_FILE\`
SELECT format('CREATE ROLE graph LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'graphpw')
  WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'graph') \\gexec
SELECT 'CREATE DATABASE graph OWNER graph'
  WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'graph') \\gexec
SQL
echo "done: role and database graph exist; an existing role keeps its password"
