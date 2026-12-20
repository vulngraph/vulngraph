# Vulngraph on ClickHouse Cloud and ClickHouse Managed Postgres

A runbook for pointing a self-hosted Vulngraph at managed datastores, from an
empty organization to DSNs. It collects what was found out the hard way, so the
next person does not rediscover it. The short version lives in
[deploy/README.md](../README.md#clickhouse-cloud-and-clickhouse-managed-postgres);
this page has the commands.

Nothing here holds a credential. Every secret goes to a mode-600 file outside
your checkout, never to a command line or a terminal.

Managed ClickHouse is supported for **fresh installs only**. Cloud creates
`Shared` databases, where migration 3 recreates its seven tables instead of
copying them, and does so only when they are empty. Migrating a populated
database needs an `Atomic` one (see
[docs/migrations.md](../../docs/migrations.md#clickhouse-version-precision-upgrade)).

## What was verified, and what was not

Verified live on a ClickHouse Cloud service (version 26.6, AWS us-east-1):

- Creating the service with the flags in step 4.
- DDL and grants through the Query API as `sql_console_admin`.
- `bootstrap-users.sh` against the real `clickhousectl` 1.0.1 and the service: a
  re-run over existing users, 19 statements ok, passwords masked, exit 0. The
  first-create path was run by hand earlier with the same statements. Changes
  made to the script after that run (input checks, the hint, withheld server
  messages) are covered by the stub test only.
- Passwords need at least 12 characters and a special character.
- `GRANT ALL` is unsupported; `SYSTEM MERGES` cannot be granted by the admin identity.
- `CREATE DATABASE` yields engine `Shared`; `ENGINE = Atomic` is refused;
  tables report `SharedReplacingMergeTree`.
- Migration 3's fresh-install SQL sequence, replayed statement by statement
  through the Query API as `sql_console_admin`: every probe (including
  `system.parts`, `system.detached_tables`, `system.mutations` and
  `select_sequential_consistency=1` on `count()`), `DROP TABLE ... SYNC` then
  `CREATE TABLE` of all seven canonical tables, and the `sync_state` seed
  `INSERT`. Migrations 1, 2 and 4 to 11 applied with zero failures on a `Shared`
  database the same way.
- The `clickhousectl` 1.0.1 release asset names and layout used in step 1.

Not verified:

- Running the real `graph migrate` binary against Cloud. The Go code that sends
  the probes (`sqlFreshStore`) has only been compiled and unit tested.
- The `graph_migrate` grants were applied and listed with `SHOW GRANTS`, but no
  one logged in as that user and ran a migration with them (that includes the
  native protocol).
- `ALTER DELETE`, `OPTIMIZE` and lightweight deletes at runtime as the `graph` user.
- Whether `graph` can set `max_execution_time`.
- PrivateLink.
- Everything about Managed Postgres in step 6: `bootstrap-postgres.sh` (tested
  only against a stub `psql`) and the IP allow-list dance.
- Possible hardening: the ClickHouse users are created with
  `IDENTIFIED WITH sha256_password BY '<cleartext>'`, so the cleartext password
  passes through the Query API and may reach Cloud's query log. ClickHouse also
  accepts `IDENTIFIED WITH sha256_hash BY '<hex sha256>'`, which would keep the
  cleartext off the wire, but that form was not tried on Cloud, so the script
  does not use it.

## 1. Install clickhousectl without `curl | sh`

Work in a private directory outside any checkout, and keep it for every step:

```bash
mkdir -m 700 ~/vulngraph-bootstrap && cd ~/vulngraph-bootstrap
```

Pick `<target>` from `aarch64-apple-darwin`, `x86_64-apple-darwin`,
`aarch64-unknown-linux-musl`, `x86_64-unknown-linux-musl`, and `<tag>` (for
example `v1.0.1`, the `v` is part of the asset names) from the
[release page](https://github.com/ClickHouse/clickhousectl/releases):

```bash
gh release download <tag> -R ClickHouse/clickhousectl \
  -p "clickhousectl-<target>-<tag>.tar.gz" -p SHA256SUMS
line=$(grep " clickhousectl-<target>-<tag>.tar.gz\$" SHA256SUMS) && \
  printf '%s\n' "$line" | shasum -a 256 -c -      # sha256sum -c - on Linux
gh attestation verify clickhousectl-<target>-<tag>.tar.gz -R ClickHouse/clickhousectl
mkdir unpacked && tar -xf clickhousectl-<target>-<tag>.tar.gz -C unpacked
mkdir -p ~/.local/bin
install -m 0755 unpacked/clickhousectl-<target>-<tag>/clickhousectl ~/.local/bin/
clickhousectl telemetry disable                    # optional
```

Run the lines one at a time and stop at the first failure. If the checksum line
is missing, `grep` fails and nothing is checked, so that command stops instead
of passing vacuously. The archive holds a directory
`clickhousectl-<target>-<tag>/` with
`clickhousectl` and `LICENSE`.

## 2. Sign in read-only and look around

OAuth sign-in is read-only.

```bash
clickhousectl cloud auth login
clickhousectl cloud org list
clickhousectl cloud org get --org <ORG>
clickhousectl cloud clickhouse list --org <ORG>
```

The CLI shows no plan tier. `org get` lists `privateEndpoints` when PrivateLink
is set up.

## 3. Request a scoped write key

Creating a service needs the Admin role (`organization:create-service`). Run
this in `~/vulngraph-bootstrap`:

```bash
umask 077
clickhousectl cloud access roles --org <ORG>
clickhousectl cloud access request --org <ORG> --perms role:<ADMIN-ROLE-UUID> \
  --purpose "bootstrap Vulngraph" --key-name vulngraph-bootstrap --json > access-request.json
```

Redirect the output with `--json > file`: it contains the key secret, and the
plain output prints it to the terminal.

The CLI saves the key in `.clickhouse/credentials.json` in the project root of
the directory where you ran the command (it prints `activeIn`; mode 0600; on
1.0.1 a `.clickhouse/.gitignore` with `*` was seen once next to it, which you
should not rely on). **Run every later `clickhousectl cloud ...` write,
including step 5, from `~/vulngraph-bootstrap`.** From anywhere else the CLI
silently falls back to the read-only OAuth identity, and the Query API then
fails with `SQL error 164 ... Cannot execute query` naming a JWT identity. The
alternative is to pass the key through `CLICKHOUSE_CLOUD_API_KEY` and
`CLICKHOUSE_CLOUD_API_SECRET`.

## 4. Create the ClickHouse service

```bash
clickhousectl cloud clickhouse create --name <NAME> --provider aws --region us-east-1 \
  --num-replicas 2 --min-replica-memory-gb 8 --max-replica-memory-gb 8 \
  --idle-scaling false --ip-allow "<EGRESS-IP>=vulngraph app egress" \
  --deletion-protection --tag app=vulngraph --json > service.json
```

- `service.json` holds the generated default password: keep it mode 600 and do
  not print it.
- Two replicas of at least 8 GB each is the smallest a new warehouse accepts.
- Idling is off because an idle service must wake first, and the first
  connection can time out.
- The IP access list holds only the app's egress (NAT) address. The default is
  allow-from-anywhere; the list is IPv4 only.

Wait for `state: running`:

```bash
clickhousectl cloud clickhouse get <SERVICE> --org <ORG>
```

## 5. Create the database, users and grants

No IP-allowed client is needed: `clickhousectl cloud clickhouse query` runs one
statement per call through the Query API as the key's identity
(`sql_console_admin`). The first use binds the key to the service's Query API
endpoint, which is a write.

[`bootstrap-users.sh`](bootstrap-users.sh) runs the statements of
[`grants.sql`](grants.sql), the reference for what each user gets. Run it from
`~/vulngraph-bootstrap` (step 3) and call it by its absolute path:

```bash
cd ~/vulngraph-bootstrap
ORG=<ORG> SERVICE=<SERVICE> \
GRAPH_MIGRATE_PASSWORD_FILE=$PWD/graph_migrate.pw GRAPH_PASSWORD_FILE=$PWD/graph.pw \
  /absolute/path/to/checkout/deploy/clickhouse-cloud/bootstrap-users.sh
```

- `DRY_RUN=1` (only that value) prints the statements with passwords masked and
  sends nothing.
- A password file that does not exist is created (mode 600) as `Vg<hex28>*Z9`.
  Cloud passwords need at least 12 characters and a special character; `*` is
  safe in a DSN and in a SQL string. An existing file must use only
  `A-Z a-z 0-9 * . _ ~ -`, contain `*` and be at least 12 characters.
- No password is on a command line: each statement is a mode-600 temporary file,
  removed on exit. A failing statement that carries a password prints only the
  server's `Code: NNN`; other server messages are printed with passwords redacted.
- The script reads and counts the statements before it touches a password file,
  stops at the first failing statement and exits 1 (not `clickhousectl`'s code).
  If the first statement fails with "JWT" or "Cannot execute" it prints the hint
  about step 3.
- It is safe to re-run (`CREATE USER IF NOT EXISTS`, grants are idempotent), but
  it cannot tell "created" from "already there". **It never changes an existing
  user's password**, so a password file that was lost and regenerated does not
  match the live user: rotate instead (below).
- Add `GRAPH_SCANNER_PASSWORD_FILE=...` only with the scanner pod, and run it
  again after the first migration (the table it grants on exists then).
- `bootstrap-users_test.sh` tests the script against a stub `clickhousectl`;
  run it with `bash`.

The database comes out as `Shared`. `ENGINE = Atomic` is refused.
`GRANT ALL` is unsupported, hence the explicit list. `SYSTEM MERGES` cannot be
granted and is not needed: migration 3's fresh-install path uses none of
`SYSTEM`.

**Rotating a ClickHouse password.** Write the statement to a mode-600 file and
send that; never put the password on a command line (`printf` is a shell
builtin, so it is in no process's argv). Run from `~/vulngraph-bootstrap`; the
old file is replaced only if the `ALTER` succeeded:

```bash
cd ~/vulngraph-bootstrap && umask 077
printf 'Vg%s*Z9' "$(openssl rand -hex 14)" > graph.pw.new
printf "ALTER USER graph IDENTIFIED WITH sha256_password BY '%s';\n" "$(cat graph.pw.new)" > rotate.sql
clickhousectl cloud clickhouse query --clickhouse <SERVICE> --org <ORG> --queries-file rotate.sql \
  && mv graph.pw.new graph.pw
rm -f rotate.sql      # then update the app's DSN secret
```

## 6. Managed Postgres (not verified end to end)

```bash
clickhousectl cloud postgres create --name <NAME> --region us-east-1 --size r6gd.medium \
  --pg-version 18 --ha-type none --ip-allow "<EGRESS-IP>:5432=vulngraph app egress" \
  --tag app=vulngraph --json > postgres.json
clickhousectl cloud postgres get <POSTGRES> --org <ORG>        # wait for state: running
```

`postgres.json` holds the admin password (user `postgres`, a real superuser):
mode 600, do not print it.

- Always port 5432 (direct). Never the pooled 6432: it is PgBouncer in
  transaction mode, which breaks migrate's session advisory lock and River's
  LISTEN/NOTIFY.
- Because the admin is a superuser, the `GRANT graph TO CURRENT_USER` step in
  [the external-datastore SQL](../README.md#external-datastores) is unnecessary.
  The Postgres 14-and-older `public` schema step does not apply to version 18.
- `clickhousectl cloud postgres query` is read-only, so it cannot create roles.
  Connect from an address in the allow list: either run the script from a host
  inside the allowed egress, or add your address for the duration:

```bash
clickhousectl cloud postgres update --postgres <POSTGRES> --add-ip-allow "<YOUR-IP>/32:5432=temp"
clickhousectl cloud postgres get <POSTGRES> --org <ORG>        # note the rule id of "temp"
# ... run the script below ...
clickhousectl cloud postgres update --postgres <POSTGRES> --remove-ip-allow <RULE-ID>
```

```bash
cd ~/vulngraph-bootstrap
PG_HOST=<host> PG_ADMIN_PASSWORD_FILE=$PWD/pg-admin.pw PG_GRAPH_PASSWORD_FILE=$PWD/pg-graph.pw \
PG_SSLROOTCERT=$PWD/postgres-ca.pem \
  /absolute/path/to/checkout/deploy/clickhouse-cloud/bootstrap-postgres.sh
```

[`bootstrap-postgres.sh`](bootstrap-postgres.sh) creates role `graph` and
database `graph` owned by it, idempotently, and checks afterwards that `graph`
can log in and owns the database (an existing database with another owner is
reported, not adopted). It needs `psql` 16 or newer and `python3`.

- The cleartext `graph` password never reaches the server: the script computes a
  SCRAM-SHA-256 verifier on your machine ([`scram_verifier.py`](scram_verifier.py),
  tested against the RFC 7677 vector) and sends only that, so no server log,
  `pg_stat_activity` or audit extension sees it. An existing role is left alone,
  password included. **No live Postgres has yet been seen to accept the
  pre-hashed verifier**; PostgreSQL documents that it stores one as given.
- The admin password goes to `psql` through a mode-600 `PGPASSFILE` in a
  temporary directory removed on exit, not through the environment or argv.
- The connection is `verify-full` against `PG_SSLROOTCERT` (the instance's CA
  file), and libpq is set to accept only SCRAM-SHA-256 (`PGREQUIREAUTH`, libpq
  16 or newer), so a man in the middle cannot get the admin password in
  cleartext. The script refuses to run without a CA unless `PG_TLS_NO_VERIFY=1`,
  which leaves the server unauthenticated (`PG_ALLOW_ANY_AUTH=1` skips the
  libpq 16 requirement). `PG_CHANNEL_BINDING=1` adds `channel_binding=require`;
  that is unverified against Managed Postgres.
- `bootstrap-postgres_test.sh` tests it against a stub `psql`. It has never run
  against a real instance.

**Rotating the role password** (same files and layout as above; the admin
password never goes into a URL or argv, only into a mode-600 `PGPASSFILE`):

```bash
cd ~/vulngraph-bootstrap && umask 077
printf 'Vg%s*Z9' "$(openssl rand -hex 14)" > pg-graph.pw.new
verifier=$(python3 -I /absolute/path/to/checkout/deploy/clickhouse-cloud/scram_verifier.py < pg-graph.pw.new)
printf '%s:5432:*:postgres:%s\n' "<host>" "$(sed -e 's/\\/\\\\/g' -e 's/:/\\:/g' pg-admin.pw)" > pgpass
export PGPASSFILE=$PWD/pgpass PGSSLMODE=verify-full PGSSLROOTCERT=$PWD/postgres-ca.pem PGREQUIREAUTH=scram-sha-256
psql --host <host> --port 5432 --username postgres --dbname postgres --no-psqlrc --no-password \
     --set ON_ERROR_STOP=1 <<SQL && mv pg-graph.pw.new pg-graph.pw
\\set verifier '$verifier'
SELECT format('ALTER ROLE graph PASSWORD %L', :'verifier') \\gexec
SQL
rm -f pgpass          # then update the app's DSN secret
```

A password file that was lost does not match the live role; rotating is the fix.

## 7. DSNs

```
databaseUrl:           postgres://graph:<pw>@<pg-host>:5432/graph?sslmode=require
clickhouseUrl:         clickhouse://graph:<pw>@<ch-host>:9440/graph?secure=true
clickhouseMigrateUrl:  clickhouse://graph_migrate:<pw>@<ch-host>:9440/graph?secure=true
```

- `sslmode=verify-full` needs the instance's CA as `sslrootcert`.
- A generated password (`Vg<hex>*Z9`) needs no escaping. Any other special
  character must be percent-encoded in a DSN.
- The scanner users are only needed with the scanner pod; see
  [deploy/README.md](../README.md#external-datastores).

## 8. Clean up

When the bootstrap is done:

- Delete the key in the ClickHouse Cloud console (Admin role; this runbook
  states no CLI command for it because none was verified).
- Delete the JSON outputs and the stored key: `rm -rf access-request.json
  service.json postgres.json .clickhouse` in `~/vulngraph-bootstrap`. Keep the
  `*.pw` files only until the DSNs are in your secret store, then delete them.
- Remove any temporary `--add-ip-allow` rule from the Postgres instance.
