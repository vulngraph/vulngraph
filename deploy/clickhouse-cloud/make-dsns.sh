#!/usr/bin/env bash
# Builds the connection strings for the three Vulngraph datastore users from
# their mode-600 password files, percent-encoding each password, and writes
# each DSN to its own mode-600 file in OUT_DIR.
#
# Usage: PG_HOST=<host> CH_HOST=<host> PG_GRAPH_PASSWORD_FILE=<path> \
#          GRAPH_PASSWORD_FILE=<path> GRAPH_MIGRATE_PASSWORD_FILE=<path> \
#          OUT_DIR=<dir> /absolute/path/to/make-dsns.sh
#
# Writes database-url, clickhouse-url and clickhouse-migrate-url to OUT_DIR and
# refuses to overwrite one. A password is read from a file by a python3 helper,
# so it is never on a command line, in the environment or in the output.
# sslmode=require encrypts but does not verify the server; verify-full needs the
# instance CA as a file inside the container, which the image does not ship.
set -euo pipefail
export LC_ALL=C

: "${PG_HOST:?set PG_HOST}"
: "${CH_HOST:?set CH_HOST}"
: "${PG_GRAPH_PASSWORD_FILE:?set PG_GRAPH_PASSWORD_FILE}"
: "${GRAPH_PASSWORD_FILE:?set GRAPH_PASSWORD_FILE}"
: "${GRAPH_MIGRATE_PASSWORD_FILE:?set GRAPH_MIGRATE_PASSWORD_FILE}"
: "${OUT_DIR:?set OUT_DIR}"

for host in "$PG_HOST" "$CH_HOST"; do
  case $host in
    '' | *[!A-Za-z0-9.-]* | -*) echo "$host: not a plain host name" >&2; exit 1 ;;
  esac
done
for path in "$PG_GRAPH_PASSWORD_FILE" "$GRAPH_PASSWORD_FILE" "$GRAPH_MIGRATE_PASSWORD_FILE" "$OUT_DIR"; do
  case $path in
    -*) echo "$path: a path must not start with '-'" >&2; exit 1 ;;
  esac
done
for file in "$PG_GRAPH_PASSWORD_FILE" "$GRAPH_PASSWORD_FILE" "$GRAPH_MIGRATE_PASSWORD_FILE"; do
  [ -f "$file" ] || { echo "$file is not a regular file" >&2; exit 1; }
  mode=$(stat -c %a "$file" 2>/dev/null || stat -f %Lp "$file")
  [ "$mode" = 600 ] || { echo "$file: mode is $mode, expected 600" >&2; exit 1; }
done
[ -d "$OUT_DIR" ] || { echo "$OUT_DIR is not a directory" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is needed to encode the passwords" >&2; exit 1; }

umask 077
python3 -I - "$OUT_DIR" \
  database-url "postgres://graph:%s@$PG_HOST:5432/graph?sslmode=require" "$PG_GRAPH_PASSWORD_FILE" \
  clickhouse-url "clickhouse://graph:%s@$CH_HOST:9440/graph?secure=true" "$GRAPH_PASSWORD_FILE" \
  clickhouse-migrate-url "clickhouse://graph_migrate:%s@$CH_HOST:9440/graph?secure=true" "$GRAPH_MIGRATE_PASSWORD_FILE" <<'PY'
import os
import sys
import urllib.parse

out_dir = sys.argv[1]
entries = [sys.argv[i:i + 3] for i in range(2, len(sys.argv), 3)]
dsns = []
for name, template, password_file in entries:
    with open(password_file, "rb") as f:
        password = f.read().decode("utf-8")
    if password.endswith("\n"):
        password = password[:-1]
    if password == "" or "\n" in password or "\r" in password:
        sys.exit(f"{password_file}: empty, or holds a line break")
    dsns.append((name, template % urllib.parse.quote(password, safe="*")))
for name, _ in dsns:
    if os.path.lexists(os.path.join(out_dir, name)):
        sys.exit(f"{os.path.join(out_dir, name)} exists; remove it first")
for name, dsn in dsns:
    path = os.path.join(out_dir, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(dsn)
    print(f"wrote {path}")
PY
