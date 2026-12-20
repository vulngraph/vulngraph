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
  env PATH="$work/bin:$PATH" PG_HOST=db.example.invalid \
    PG_ADMIN_PASSWORD_FILE="$work/admin.pw" PG_GRAPH_PASSWORD_FILE="$work/graph.pw" \
    TMPDIR="$work/tmp" STUB_RECORD="$work/record" STUB_PGPASSFILE_PATH="$work/pgpass.path" "$@" \
    bash "$script" >"$out" 2>&1
}

printf '%s' 'adm:in\pass*word' >"$work/admin.pw"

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
check contains "$env_section" "PGSSLMODE=require"
check contains "$(cat "$work/out1")" "does not authenticate the server"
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

# 3. With a CA file: verify-full and the root cert; channel binding is opt-in.
printf 'ca' >"$work/ca.pem"
check run "$work/out3" PG_SSLROOTCERT="$work/ca.pem"
check contains "$(cat "$work/record")" "PGSSLMODE=verify-full"
check contains "$(cat "$work/record")" "PGSSLROOTCERT=$work/ca.pem"
check lacks "$(cat "$work/record")" "PGCHANNELBINDING"
check run "$work/out3b" PG_CHANNEL_BINDING=1
check contains "$(cat "$work/record")" "PGCHANNELBINDING=require"

# 4. Refusals send nothing: pooled port, option-like paths, unsafe password files.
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
refuse "pooled port" PG_PORT=6432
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
