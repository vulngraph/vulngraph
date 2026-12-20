#!/usr/bin/env bash
# Tests bootstrap-postgres.sh against a stub psql. Run with any bash:
# bash bootstrap-postgres_test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script="$here/bootstrap-postgres.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
mkdir "$work/bin" "$work/tmp"

# The stub records everything psql could be given: argv, stdin, environment and
# the PGPASSFILE it would read.
cat >"$work/bin/psql" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *--version*) echo "psql (PostgreSQL) ${STUB_PSQL_VERSION:-16.4}"; exit 0 ;;
  *--command*) echo "${STUB_VERIFY:-1}"; exit 0 ;;
esac
{
  echo "ARGV: $*"
  echo "STDIN-BEGIN"
  cat
  echo "STDIN-END"
  echo "ENV-BEGIN"
  env
  echo "ENV-END"
  echo "PGPASSFILE-MODE: $(stat -c %a "$PGPASSFILE" 2>/dev/null || stat -f %Lp "$PGPASSFILE")"
  echo "PGPASSFILE-BEGIN"
  cat "$PGPASSFILE"
  echo "PGPASSFILE-END"
} >"$STUB_RECORD"
echo "$PGPASSFILE" >"$STUB_PGPASSFILE_PATH"
[ -z "${STUB_FAIL:-}" ]
STUB
chmod +x "$work/bin/psql"

# python3 wrapper: logs argv and environment, then runs the real one.
real_python=$(command -v python3)
cat >"$work/bin/python3" <<STUB
#!/usr/bin/env bash
{ echo "ARGV: \$*"; env; } >>"\$STUB_PYTHON_LOG"
exec "$real_python" "\$@"
STUB
chmod +x "$work/bin/python3"

check() {
  if ! "$@"; then
    echo "FAIL: $*" >&2
    fail=1
  fi
}
contains() { case $1 in *"$2"*) return 0 ;; *) return 1 ;; esac; }
lacks() { ! contains "$1" "$2"; }

run() { # run <outfile> [VAR=value ...]
  local out=$1
  shift
  env PATH="$work/bin:$PATH" PG_HOST=db.example.invalid PG_SSLROOTCERT="$work/ca.pem" STUB_PYTHON_LOG="$work/python.log" \
    PG_ADMIN_PASSWORD_FILE="$work/admin.pw" PG_GRAPH_PASSWORD_FILE="$work/graph.pw" \
    TMPDIR="$work/tmp" STUB_RECORD="$work/record" STUB_PGPASSFILE_PATH="$work/pgpass.path" "$@" \
    bash "$script" >"$out" 2>&1
}

printf '%s' 'adm:in\pass*word' >"$work/admin.pw"
printf 'ca' >"$work/ca.pem"

# 1. A first run generates the graph password and sends only its verifier.
check run "$work/out1"
graph_pw=$(cat "$work/graph.pw")
record=$(cat "$work/record")
check [ "$(stat -c %a "$work/graph.pw" 2>/dev/null || stat -f %Lp "$work/graph.pw")" = 600 ]
section() { # section <begin> <end>: the text between two marker lines
  printf '%s\n' "$record" | sed -n "/^$1\$/,/^$2\$/p"
}
check lacks "$record" "$graph_pw"
check lacks "$(cat "$work/out1")" "$graph_pw"
check contains "$(section STDIN-BEGIN STDIN-END)" "SCRAM-SHA-256\$4096:"
check contains "$(section STDIN-BEGIN STDIN-END)" "WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'graph')"
check contains "$record" "ARGV: --host db.example.invalid --port 5432 --username postgres"
env_section=$(section ENV-BEGIN ENV-END)
check lacks "$env_section" "PGPASSWORD"
check lacks "$env_section" "adm:in"
check contains "$env_section" "PGSSLMODE=verify-full"
check contains "$env_section" "PGREQUIREAUTH=scram-sha-256"
# The verifier sent is the one for the graph password (and its salt), not for another file.
verifier_line=$(printf '%s\n' "$record" | sed -n "s/^.*set verifier '\\(.*\\)'\$/\\1/p")
# shellcheck disable=SC2016
salt=$(printf '%s' "$verifier_line" | sed 's/^SCRAM-SHA-256\$4096:\([^$]*\)\$.*/\1/')
check [ "$(python3 -I - "$here" "$work/graph.pw" "$salt" "$verifier_line" <<'PY'
import base64, sys
sys.path.insert(0, sys.argv[1])
import scram_verifier
password = open(sys.argv[2], "rb").read().rstrip(b"\n")
want = scram_verifier.verifier(password, base64.b64decode(sys.argv[3]))
print("match" if want == sys.argv[4] else "differ")
PY
)" = match ]
# The graph password is not in the argv or environment of the python helper.
check lacks "$(cat "$work/python.log")" "$graph_pw"
check lacks "$(cat "$work/python.log")" "adm:in"
# The admin password is only in the PGPASSFILE, escaped for the pgpass format.
check contains "$record" 'PGPASSFILE-MODE: 600'
check contains "$(section PGPASSFILE-BEGIN PGPASSFILE-END)" 'db.example.invalid:5432:*:postgres:adm\:in\\pass*word'
check lacks "$(section STDIN-BEGIN STDIN-END)" "adm:in"
check lacks "$(section ARGV: STDIN-BEGIN)" "adm:in"
check [ ! -e "$(cat "$work/pgpass.path")" ]
check [ -z "$(ls -A "$work/tmp")" ]

# 2. A re-run keeps the password file and still sends no cleartext.
check run "$work/out2"
check [ "$(cat "$work/graph.pw")" = "$graph_pw" ]
check lacks "$(cat "$work/record")" "$graph_pw"

# 3. TLS and authentication: a CA is required unless PG_TLS_NO_VERIFY=1.
check lacks "$(cat "$work/record")" "PGCHANNELBINDING"
check run "$work/out3b" PG_CHANNEL_BINDING=1
check contains "$(cat "$work/record")" "PGCHANNELBINDING=require"
check run "$work/out3c" PG_SSLROOTCERT= PG_TLS_NO_VERIFY=1
check contains "$(cat "$work/record")" "PGSSLMODE=require"
check contains "$(cat "$work/out3c")" "server is not authenticated"
check run "$work/out3d" PG_ALLOW_ANY_AUTH=1 STUB_PSQL_VERSION=15.2
check lacks "$(cat "$work/record")" "PGREQUIREAUTH"

# 4. Refusals send nothing: no CA, old libpq, pooled port, option-like paths,
# unsafe password files.
refuse() { # refuse <label> [VAR=value ...]
  local label=$1
  shift
  rm -f "$work/record"
  if run "$work/outr" "$@"; then
    echo "FAIL: $label must be refused" >&2
    fail=1
  fi
  check [ ! -e "$work/record" ]
}
refuse "missing CA" PG_SSLROOTCERT=
refuse "old libpq" STUB_PSQL_VERSION=15.2
refuse "pooled port" PG_PORT=6432
refuse "pooled port, zero padded" PG_PORT=06432
refuse "option-like path" PG_GRAPH_PASSWORD_FILE=-rf
printf "a'b*cdefghijkl" >"$work/bad1.pw"
refuse "quote in password" PG_GRAPH_PASSWORD_FILE="$work/bad1.pw"
printf 'short*' >"$work/bad2.pw"
refuse "short password" PG_GRAPH_PASSWORD_FILE="$work/bad2.pw"
printf 'abc*defghijkl\r' >"$work/bad3.pw"
refuse "CR in password" PG_GRAPH_PASSWORD_FILE="$work/bad3.pw"
printf 'admin\r' >"$work/bad4.pw"
refuse "CR in admin password" PG_ADMIN_PASSWORD_FILE="$work/bad4.pw"
check [ -z "$(ls -A "$work/tmp")" ]

# 4b. An existing database with another owner (or a role that cannot log in) is
# not reported as done.
if run "$work/out4b" STUB_VERIFY=0; then
  echo "FAIL: a failed ownership check must fail the script" >&2
  fail=1
fi
check lacks "$(cat "$work/out4b")" "done:"
check contains "$(cat "$work/out1")" "done: role graph"

# 5. A failing psql fails the script and still removes the PGPASSFILE.
if run "$work/out5" STUB_FAIL=1; then
  echo "FAIL: psql failure must fail the script" >&2
  fail=1
fi
check [ ! -e "$(cat "$work/pgpass.path")" ]
check [ -z "$(ls -A "$work/tmp")" ]

if [ "$fail" -ne 0 ]; then
  echo "bootstrap-postgres_test.sh: FAILED" >&2
  exit 1
fi
echo "bootstrap-postgres_test.sh: ok"
