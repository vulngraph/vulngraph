#!/usr/bin/env bash
# Creates the Vulngraph database, users and grants on a ClickHouse Cloud
# service through the Query API, one statement per call, from grants.sql.
#
# Usage: ORG=<org-id> SERVICE=<service-id-or-name> \
#          GRAPH_MIGRATE_PASSWORD_FILE=<path> GRAPH_PASSWORD_FILE=<path> \
#          [GRAPH_SCANNER_PASSWORD_FILE=<path>] [DRY_RUN=1] \
#          deploy/clickhouse-cloud/bootstrap-users.sh
#
# A password file that does not exist is created (mode 600) with a generated
# password. A password never appears on a command line or in the output: each
# statement goes to clickhousectl as a mode-600 temporary file.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
grants="${GRANTS_FILE:-$here/grants.sql}"
: "${ORG:?set ORG to the organization id}"
: "${SERVICE:?set SERVICE to the service id or name}"
: "${GRAPH_MIGRATE_PASSWORD_FILE:?set GRAPH_MIGRATE_PASSWORD_FILE}"
: "${GRAPH_PASSWORD_FILE:?set GRAPH_PASSWORD_FILE}"
dry_run="${DRY_RUN:-}"
scanner_file="${GRAPH_SCANNER_PASSWORD_FILE:-}"

umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Cloud wants at least 12 characters with a special one. '*' is the special
# character that is safe in a URL and a SQL string, so the shape is fixed.
read_password() {
  local file=$1 pw
  if [ ! -e "$file" ]; then
    printf 'Vg%s*Z9' "$(openssl rand -hex 14)" >"$file"
    chmod 600 "$file"
    echo "created password file $file" >&2
  fi
  pw=$(cat "$file")
  case $pw in
    *[!A-Za-z0-9*._~-]* | '') echo "$file: only A-Z a-z 0-9 * . _ ~ - are allowed" >&2; return 1 ;;
  esac
  case $pw in
    *'*'*) ;;
    *) echo "$file: Cloud needs a special character; include '*'" >&2; return 1 ;;
  esac
  if [ "${#pw}" -lt 12 ]; then
    echo "$file: shorter than 12 characters" >&2
    return 1
  fi
  printf '%s' "$pw"
}

migrate_pw=__unused__
app_pw=__unused__
scanner_pw=__unused__
if [ -z "$dry_run" ]; then
  command -v clickhousectl >/dev/null || { echo "clickhousectl is not on PATH" >&2; exit 1; }
  migrate_pw=$(read_password "$GRAPH_MIGRATE_PASSWORD_FILE")
  app_pw=$(read_password "$GRAPH_PASSWORD_FILE")
  if [ -n "$scanner_file" ]; then
    scanner_pw=$(read_password "$scanner_file")
  fi
fi

# redact hides every password in text the server or the shell produced.
redact() {
  local text=$1 pw
  for pw in "$migrate_pw" "$app_pw" "$scanner_pw"; do
    text=${text//"$pw"/'********'}
  done
  printf '%s' "$text"
}

# statements prints the statements of the wanted sections, one per line.
statements() {
  local section="" line
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      '-- @section '*) section=${line#-- @section } ;;
      '--'* | '') ;;
      *)
        case $section in
          base) printf '%s\n' "$line" ;;
          scanner) if [ -n "$scanner_file" ]; then printf '%s\n' "$line"; fi ;;
        esac
        ;;
    esac
  done <"$grants"
}

fill() {
  local s=$1
  s=${s//__GRAPH_MIGRATE_PASSWORD__/$migrate_pw}
  s=${s//__GRAPH_SCANNER_PASSWORD__/$scanner_pw}
  s=${s//__GRAPH_PASSWORD__/$app_pw}
  printf '%s' "$s"
}

n=0
while IFS= read -r statement; do
  n=$((n + 1))
  if [ -n "$dry_run" ]; then
    printf '%02d  %s\n' "$n" "$statement" | sed "s/'__[A-Z_]*PASSWORD__'/'********'/"
    continue
  fi
  file="$tmp/statement-$n.sql"
  fill "$statement" >"$file"
  if out=$(clickhousectl cloud clickhouse query --clickhouse "$SERVICE" --org "$ORG" --queries-file "$file" 2>&1); then
    printf '%02d  ok      %s\n' "$n" "$(redact "$statement" | sed "s/'__[A-Z_]*PASSWORD__'/'********'/")"
  else
    printf '%02d  FAILED  %s\n' "$n" "$(redact "$statement" | sed "s/'__[A-Z_]*PASSWORD__'/'********'/")" >&2
    printf '%s\n' "$(redact "$out")" >&2
    if [ "$n" -eq 1 ]; then
      case $out in
        *JWT* | *'Cannot execute'*)
          echo "hint: this looks like the read-only OAuth identity. The scoped key from 'cloud access request' is only used in the directory where you ran it (.clickhouse/credentials.json); run this from there, or pass the key via CLICKHOUSE_CLOUD_API_KEY / CLICKHOUSE_CLOUD_API_SECRET." >&2
          ;;
      esac
    fi
    exit 1
  fi
  rm -f "$file"
done < <(statements)

if [ -n "$dry_run" ]; then
  echo "dry run: nothing was sent"
else
  echo "done: $n statements. CREATE USER IF NOT EXISTS keeps an existing user's password; a re-run changes nothing."
fi
