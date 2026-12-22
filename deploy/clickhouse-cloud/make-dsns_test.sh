#!/usr/bin/env bash
# Tests make-dsns.sh. Run with any bash: bash make-dsns_test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script="$here/make-dsns.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
mkdir "$work/bin" "$work/out"

# Logging wrapper around the real python3: records argv and environment.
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
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

run() { # run <outfile> [VAR=value ...]
  local out=$1
  shift
  env PATH="$work/bin:$PATH" STUB_PYTHON_LOG="$work/python.log" PG_HOST=pg.example.invalid CH_HOST=ch.example.invalid \
    PG_GRAPH_PASSWORD_FILE="$work/pg.pw" GRAPH_PASSWORD_FILE="$work/graph.pw" \
    GRAPH_MIGRATE_PASSWORD_FILE="$work/migrate.pw" OUT_DIR="$work/out" "$@" \
    bash "$script" >"$out" 2>&1
}

# The passwords hold characters that break a URL unless they are encoded.
pg_pw='p/g@:#?%x*Z9 y'
printf '%s\n' "$pg_pw" >"$work/pg.pw"
printf 'Vg0123456789abcdef0123456789*Z9' >"$work/graph.pw"
printf 'a+b&c=d;e*f!' >"$work/migrate.pw"
chmod 600 "$work/pg.pw" "$work/graph.pw" "$work/migrate.pw"

# 1. Each DSN lands in its own mode-600 file, encoded, and no password is printed or passed in argv.
check run "$work/out1"
check [ "$(cat "$work/out/database-url")" = 'postgres://graph:p%2Fg%40%3A%23%3F%25x*Z9%20y@pg.example.invalid:5432/graph?sslmode=require' ]
check [ "$(cat "$work/out/clickhouse-url")" = 'clickhouse://graph:Vg0123456789abcdef0123456789*Z9@ch.example.invalid:9440/graph?secure=true' ]
check [ "$(cat "$work/out/clickhouse-migrate-url")" = 'clickhouse://graph_migrate:a%2Bb%26c%3Dd%3Be*f%21@ch.example.invalid:9440/graph?secure=true' ]
for name in database-url clickhouse-url clickhouse-migrate-url; do
  check [ "$(mode_of "$work/out/$name")" = 600 ]
done
for secret in "$pg_pw" 'Vg0123456789abcdef0123456789*Z9' 'a+b&c=d;e*f!'; do
  check lacks "$(cat "$work/out1")" "$secret"
  check lacks "$(cat "$work/python.log")" "$secret"
done

# 2. A DSN round-trips through a URL parser to the original password.
check [ "$(python3 -I - "$work/out/database-url" <<'PY'
import sys, urllib.parse
u = urllib.parse.urlsplit(open(sys.argv[1]).read())
print(urllib.parse.unquote(u.password), u.hostname, u.port)
PY
)" = "$pg_pw pg.example.invalid 5432" ]

# 3. An existing output file is never overwritten, and nothing is written for the others.
rm "$work/out/clickhouse-url"
before=$(cat "$work/out/database-url")
if run "$work/out3"; then
  echo "FAIL: an existing DSN file must be refused" >&2
  fail=1
fi
check [ ! -e "$work/out/clickhouse-url" ]
check [ "$(cat "$work/out/database-url")" = "$before" ]

# 4. Refusals write nothing.
refuse() { # refuse <label> [VAR=value ...]
  local label=$1
  shift
  rm -f "$work/out/"*
  if run "$work/outr" "$@"; then
    echo "FAIL: $label must be refused" >&2
    fail=1
  fi
  check [ -z "$(ls -A "$work/out")" ]
}
refuse "host with a slash" PG_HOST=pg/evil
refuse "option-like host" CH_HOST=-x
refuse "option-like path" OUT_DIR=-rf
refuse "missing output directory" OUT_DIR="$work/nope"
refuse "missing password file" GRAPH_PASSWORD_FILE="$work/missing.pw"
printf 'abcdefghijkl*\r\n' >"$work/crlf.pw"
chmod 600 "$work/crlf.pw"
refuse "CR in password" GRAPH_PASSWORD_FILE="$work/crlf.pw"
printf '\n' >"$work/empty.pw"
chmod 600 "$work/empty.pw"
refuse "empty password" GRAPH_PASSWORD_FILE="$work/empty.pw"
printf 'abcdefghijkl*' >"$work/open.pw"
chmod 644 "$work/open.pw"
refuse "password file readable by others" GRAPH_PASSWORD_FILE="$work/open.pw"

if [ "$fail" -ne 0 ]; then
  echo "make-dsns_test.sh: FAILED" >&2
  exit 1
fi
echo "make-dsns_test.sh: ok"
