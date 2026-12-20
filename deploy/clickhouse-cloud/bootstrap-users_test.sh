#!/usr/bin/env bash
# Tests bootstrap-users.sh against a stub clickhousectl. Run with any bash
# (CI uses the runner's; macOS ships 3.2): bash bootstrap-users_test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script="$here/bootstrap-users.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

mkdir "$work/bin" "$work/tmp"
cat >"$work/bin/clickhousectl" <<'STUB'
#!/usr/bin/env bash
# Records argv and the statement file's content; fails on request.
printf '%s\n' "$*" >>"$STUB_ARGV"
file=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--queries-file" ]; then file=$2; fi
  shift
done
stmt=$(cat "$file")
printf '%s\n' "$stmt" >>"$STUB_STATEMENTS"
if [ -n "${STUB_FAIL_ON:-}" ] && [[ $stmt == *"$STUB_FAIL_ON"* ]]; then
  echo "${STUB_FAIL_MSG:-Code: 497. ACCESS_DENIED} while running: $stmt" >&2
  exit 1
fi
echo ok
STUB
chmod +x "$work/bin/clickhousectl"

# openssl stub: the real one unless told to fail or to lose a race.
real_openssl=$(command -v openssl)
cat >"$work/bin/openssl" <<STUB
#!/usr/bin/env bash
if [ "\${STUB_OPENSSL:-}" = fail ]; then exit 1; fi
if [ "\${STUB_OPENSSL:-}" = race ]; then printf 'Other*Content12' >"\$STUB_RACE_FILE"; fi
exec "$real_openssl" "\$@"
STUB
chmod +x "$work/bin/openssl"

check() {
  if ! "$@"; then
    echo "FAIL: $*" >&2
    fail=1
  fi
}
contains() { case $1 in *"$2"*) return 0 ;; *) return 1 ;; esac; }
lacks() { ! contains "$1" "$2"; }

run() { # run <outfile> [VAR=value ...]; stdout and stderr of the script go to outfile
  local out=$1
  shift
  env PATH="$work/bin:$PATH" ORG=org1 SERVICE=svc1 \
    GRAPH_MIGRATE_PASSWORD_FILE="$work/migrate.pw" GRAPH_PASSWORD_FILE="$work/app.pw" \
    TMPDIR="$work/tmp" STUB_ARGV="$work/argv.log" STUB_STATEMENTS="$work/statements.log" "$@" \
    bash "$script" >"$out" 2>&1
}

# Expected statements: grants.sql, base section, placeholders filled in.
expected() {
  local section="" line
  while IFS= read -r line; do
    case $line in
      '-- @section '*) section=${line#-- @section } ;;
      '--'* | '') ;;
      *) if [ "$section" = base ]; then printf '%s\n' "$line"; fi ;;
    esac
  done <"$here/grants.sql"
}

# 1. A first run creates both password files (mode 600) and sends every statement.
: >"$work/argv.log"
: >"$work/statements.log"
check run "$work/out1"
migrate_pw=$(cat "$work/migrate.pw")
app_pw=$(cat "$work/app.pw")
check [ "$(stat -c %a "$work/migrate.pw" 2>/dev/null || stat -f %Lp "$work/migrate.pw")" = 600 ]
if ! [[ $migrate_pw =~ ^Vg[0-9a-f]{28}\*Z9$ ]]; then echo "FAIL: password shape" >&2; fail=1; fi
want=$(expected | sed "s/__GRAPH_MIGRATE_PASSWORD__/$migrate_pw/; s/__GRAPH_PASSWORD__/$app_pw/")
check [ "$(cat "$work/statements.log")" = "$want" ]
argv=$(cat "$work/argv.log")
out1=$(cat "$work/out1")
for pw in "$migrate_pw" "$app_pw"; do
  check lacks "$argv" "$pw"
  check lacks "$out1" "$pw"
done
check contains "$argv" "--clickhouse svc1 --org org1 --queries-file"
check [ "$(wc -l <"$work/statements.log")" -eq "$(expected | wc -l)" ]

# 2. A re-run keeps the passwords and sends the same statements again.
: >"$work/statements.log"
check run "$work/out2"
check [ "$(cat "$work/migrate.pw")" = "$migrate_pw" ]
check [ "$(cat "$work/statements.log")" = "$want" ]

# 3. The first failure stops the run, exits non-zero and does not leak a password.
: >"$work/statements.log"
if run "$work/out3" STUB_FAIL_ON="GRANT SELECT ON system.detached_tables"; then
  echo "FAIL: a failing statement must fail the script" >&2
  fail=1
fi
out3=$(cat "$work/out3")
check contains "$out3" "FAILED"
check contains "$out3" "ACCESS_DENIED"
check [ "$(wc -l <"$work/statements.log")" -eq 4 ]
check lacks "$out3" "$migrate_pw"
check [ -z "$(ls -A "$work/tmp")" ]

# 3b. A failing statement that carries a password prints only the server's
# code, never its message (which may quote the statement).
: >"$work/statements.log"
if run "$work/out3b" STUB_FAIL_ON="CREATE USER IF NOT EXISTS graph_migrate"; then fail=1; fi
out3b=$(cat "$work/out3b")
check lacks "$out3b" "$migrate_pw"
check contains "$out3b" "Code: 497"
check contains "$out3b" "withheld"
check contains "$out3b" "BY '********'"

# 3c. A read-only identity failure on the first statement prints the hint.
: >"$work/statements.log"
if run "$work/out3c" STUB_FAIL_ON="CREATE DATABASE" STUB_FAIL_MSG="SQL error 164: Cannot execute query for JWT identity"; then fail=1; fi
check contains "$(cat "$work/out3c")" "hint:"
check contains "$(cat "$work/out3c")" "CLICKHOUSE_CLOUD_API_KEY"

# 3d. An ordinary failure on the first statement does not.
if run "$work/out3d" STUB_FAIL_ON="CREATE DATABASE"; then fail=1; fi
check contains "$(cat "$work/out3d")" "ACCESS_DENIED"
check lacks "$(cat "$work/out3d")" "hint:"
check [ -z "$(ls -A "$work/tmp")" ]

# 4. Password files that are weak or unsafe for SQL and URLs are refused before
# anything is sent.
i=0
while IFS= read -r content; do
  i=$((i + 1))
  printf '%b' "$content" >"$work/bad$i.pw"
  : >"$work/statements.log"
  if run "$work/out4" GRAPH_PASSWORD_FILE="$work/bad$i.pw"; then
    echo "FAIL: password file $i must be refused" >&2
    fail=1
  fi
  check [ ! -s "$work/statements.log" ]
done <<'CASES'
short
a'b*cdefghijkl
has space*abcdefg
dollar$*abcdefgh
non-ascii-\0303\0251*abcdef
abcdefghijklmnop
cr-in-it*abcdef\r
back\\slash*abcdef
CASES
check [ -z "$(ls -A "$work/tmp")" ]

# 4b. A missing, empty or CRLF grants file never reports success and creates no
# password file.
if run "$work/out4b" GRANTS_FILE="$work/missing.sql" GRAPH_MIGRATE_PASSWORD_FILE="$work/n1.pw" GRAPH_PASSWORD_FILE="$work/n2.pw"; then
  echo "FAIL: a missing grants file must fail" >&2
  fail=1
fi
printf '%s\n' '-- only a comment' >"$work/empty.sql"
if run "$work/out4c" GRANTS_FILE="$work/empty.sql" GRAPH_MIGRATE_PASSWORD_FILE="$work/n1.pw" GRAPH_PASSWORD_FILE="$work/n2.pw"; then
  echo "FAIL: a grants file without statements must fail" >&2
  fail=1
fi
check [ ! -e "$work/n1.pw" ]
check [ ! -e "$work/n2.pw" ]
sed 's/$/\r/' "$here/grants.sql" >"$work/crlf.sql"
: >"$work/statements.log"
check run "$work/out4d" GRANTS_FILE="$work/crlf.sql"
check [ "$(cat "$work/statements.log")" = "$want" ]
check [ -z "$(ls -A "$work/tmp")" ]

# 4c. DRY_RUN accepts only 1.
if run "$work/out4e" DRY_RUN=yes; then fail=1; fi

# 4d. A regenerated password file is announced as applying to new users only.
rm -f "$work/new-migrate.pw"
check run "$work/out4f" GRAPH_MIGRATE_PASSWORD_FILE="$work/new-migrate.pw"
check contains "$(cat "$work/out4f")" "applied only if the user does not exist"

# 5. DRY_RUN sends nothing, creates no password file and masks passwords.
rm -f "$work/dry-migrate.pw" "$work/dry-app.pw"
: >"$work/argv.log"
check run "$work/out5" DRY_RUN=1 GRAPH_MIGRATE_PASSWORD_FILE="$work/dry-migrate.pw" GRAPH_PASSWORD_FILE="$work/dry-app.pw"
check [ ! -s "$work/argv.log" ]
check [ ! -e "$work/dry-migrate.pw" ]
out5=$(cat "$work/out5")
check contains "$out5" "CREATE USER IF NOT EXISTS graph_migrate IDENTIFIED WITH sha256_password BY '********'"
check lacks "$out5" "__GRAPH"

# 6. The scanner section runs only when its password file is given.
: >"$work/statements.log"
check run "$work/out6" GRAPH_SCANNER_PASSWORD_FILE="$work/scanner.pw"
check contains "$(cat "$work/statements.log")" "graph_scanner"
check lacks "$(cat "$work/out6")" "$(cat "$work/scanner.pw")"

# 6. A JWT failure after the first statement gets no hint.
: >"$work/statements.log"
if run "$work/out6b" STUB_FAIL_ON="GRANT SELECT ON system.detached_tables" STUB_FAIL_MSG="SQL error 164: Cannot execute query for JWT identity"; then fail=1; fi
check lacks "$(cat "$work/out6b")" "hint:"

# 7. A server message that echoes a password is redacted (statement without a placeholder).
: >"$work/statements.log"
if run "$work/out7" STUB_FAIL_ON="GRANT SELECT ON system.parts TO graph_migrate" STUB_FAIL_MSG="denied; password was $migrate_pw"; then fail=1; fi
check lacks "$(cat "$work/out7")" "$migrate_pw"
check contains "$(cat "$work/out7")" "password was ********"

# 8. A failing openssl creates no file, reports no creation and sends nothing.
: >"$work/statements.log"
rm -f "$work/o-migrate.pw"
if run "$work/out8" STUB_OPENSSL=fail GRAPH_MIGRATE_PASSWORD_FILE="$work/o-migrate.pw"; then
  echo "FAIL: openssl failure must fail the script" >&2
  fail=1
fi
check [ ! -e "$work/o-migrate.pw" ]
check lacks "$(cat "$work/out8")" "created password file"
check [ ! -s "$work/statements.log" ]

# 9. A file that appears between the existence check and the write is never
# overwritten and its content is never sent.
: >"$work/statements.log"
rm -f "$work/r-migrate.pw"
if run "$work/out9" STUB_OPENSSL=race STUB_RACE_FILE="$work/r-migrate.pw" GRAPH_MIGRATE_PASSWORD_FILE="$work/r-migrate.pw"; then
  echo "FAIL: losing the creation race must fail the script" >&2
  fail=1
fi
check [ "$(cat "$work/r-migrate.pw")" = "Other*Content12" ]
check [ ! -s "$work/statements.log" ]
check lacks "$(cat "$work/out9")" "created password file"
check [ -z "$(ls -A "$work/tmp")" ]

if [ "$fail" -ne 0 ]; then
  echo "bootstrap-users_test.sh: FAILED" >&2
  exit 1
fi
echo "bootstrap-users_test.sh: ok"
