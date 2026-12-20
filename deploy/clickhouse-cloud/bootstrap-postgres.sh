#!/usr/bin/env bash
# Creates the graph role and database on ClickHouse Managed Postgres (or any
# Postgres whose admin is a superuser). NOT yet verified end to end.
#
# Usage: PG_HOST=<host> PG_ADMIN_PASSWORD_FILE=<path> PG_GRAPH_PASSWORD_FILE=<path> \
#          [PG_SSLROOTCERT=<ca file>] [PG_CHANNEL_BINDING=1] \
#          /absolute/path/to/bootstrap-postgres.sh
#
# Needs psql, python3 (it computes the SCRAM-SHA-256 verifier of the graph
# password) and a client address in the instance's IP allow list. Always the
# direct port, 5432: the pooled port 6432 (PgBouncer, transaction mode) breaks
# migrate's session advisory lock and River's LISTEN/NOTIFY.
#
# The cleartext graph password never leaves this machine: the server gets only
# the verifier, so no server log, pg_stat_activity or audit extension sees it.
# The admin password reaches psql through a mode-600 PGPASSFILE in a temporary
# directory removed on exit; no password is on a command line or in the
# environment. A missing PG_GRAPH_PASSWORD_FILE is created (mode 600) with a
# generated password, and an existing role is left as it is, including its
# password. With PG_SSLROOTCERT the connection uses verify-full; without it only
# `require`, which encrypts but does not authenticate the server.
# PG_CHANNEL_BINDING=1 adds channel_binding=require; that is unverified against
# Managed Postgres.
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
: "${PG_HOST:?set PG_HOST}"
: "${PG_ADMIN_PASSWORD_FILE:?set PG_ADMIN_PASSWORD_FILE}"
: "${PG_GRAPH_PASSWORD_FILE:?set PG_GRAPH_PASSWORD_FILE}"
admin_user="${PG_ADMIN_USER:-postgres}"
port="${PG_PORT:-5432}"
case $port in
  6432) echo "refusing the pooled port 6432; use 5432" >&2; exit 1 ;;
  '' | *[!0-9]*) echo "PG_PORT must be a number" >&2; exit 1 ;;
esac
for path in "$PG_ADMIN_PASSWORD_FILE" "$PG_GRAPH_PASSWORD_FILE" "${PG_SSLROOTCERT:-}"; do
  case $path in
    -*) echo "$path: a path must not start with '-'" >&2; exit 1 ;;
  esac
done
command -v psql >/dev/null || { echo "psql is not on PATH" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is needed for the SCRAM verifier" >&2; exit 1; }

umask 077
tmp=$(mktemp -d "${TMPDIR:-/tmp}/bootstrap-postgres.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

if [ ! -e "$PG_GRAPH_PASSWORD_FILE" ]; then
  command -v openssl >/dev/null || { echo "openssl is needed to generate $PG_GRAPH_PASSWORD_FILE" >&2; exit 1; }
  generated=$(openssl rand -hex 14)
  (set -o noclobber && printf 'Vg%s*Z9' "$generated" >"$PG_GRAPH_PASSWORD_FILE")
  chmod 600 "$PG_GRAPH_PASSWORD_FILE"
  echo "created password file $PG_GRAPH_PASSWORD_FILE. It is applied only if the role does not exist yet;" \
    "an existing role keeps its password (see the README on rotation)." >&2
fi
[ -f "$PG_GRAPH_PASSWORD_FILE" ] || { echo "$PG_GRAPH_PASSWORD_FILE is not a regular file" >&2; exit 1; }
[ -f "$PG_ADMIN_PASSWORD_FILE" ] || { echo "$PG_ADMIN_PASSWORD_FILE is not a regular file" >&2; exit 1; }

graph_pw=$(cat -- "$PG_GRAPH_PASSWORD_FILE")
case $graph_pw in
  *[!A-Za-z0-9*._~-]* | '') echo "$PG_GRAPH_PASSWORD_FILE: only A-Z a-z 0-9 * . _ ~ - are allowed" >&2; exit 1 ;;
esac
if [ "${#graph_pw}" -lt 12 ]; then
  echo "$PG_GRAPH_PASSWORD_FILE: shorter than 12 characters" >&2
  exit 1
fi
unset graph_pw

admin_pw=$(cat -- "$PG_ADMIN_PASSWORD_FILE")
case $admin_pw in
  *$'\r'* | *$'\n'* | '') echo "$PG_ADMIN_PASSWORD_FILE: empty, or holds a line break" >&2; exit 1 ;;
esac
escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/:/\\:/g'; }
pgpass="$tmp/pgpass"
printf '%s:%s:*:%s:%s\n' "$(escape "$PG_HOST")" "$port" "$(escape "$admin_user")" "$(escape "$admin_pw")" >"$pgpass"
chmod 600 "$pgpass"
unset admin_pw
export PGPASSFILE="$pgpass"

if [ -n "${PG_SSLROOTCERT:-}" ]; then
  [ -r "$PG_SSLROOTCERT" ] || { echo "cannot read $PG_SSLROOTCERT" >&2; exit 1; }
  export PGSSLMODE=verify-full PGSSLROOTCERT="$PG_SSLROOTCERT"
else
  echo "warning: no PG_SSLROOTCERT; sslmode=require encrypts but does not authenticate the server" >&2
  export PGSSLMODE=require
fi
if [ "${PG_CHANNEL_BINDING:-}" = 1 ]; then
  export PGCHANNELBINDING=require
fi

verifier=$(python3 -I "$here/scram_verifier.py" <"$PG_GRAPH_PASSWORD_FILE")

psql --host "$PG_HOST" --port "$port" --username "$admin_user" --dbname postgres \
  --no-psqlrc --no-password --set ON_ERROR_STOP=1 --quiet <<SQL
\\set verifier '$verifier'
SELECT format('CREATE ROLE graph LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'verifier')
  WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'graph') \\gexec
SELECT 'CREATE DATABASE graph OWNER graph'
  WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'graph') \\gexec
SQL
echo "done: role and database graph exist; an existing role keeps its password"
