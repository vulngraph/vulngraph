# Vulngraph on ClickHouse Cloud and ClickHouse Managed Postgres

A runbook for pointing a self-hosted Vulngraph at managed datastores, from an
empty organization to DSNs. It collects what was found out the hard way, so the
next person does not rediscover it. The short version lives in
[deploy/README.md](../README.md#clickhouse-cloud-and-clickhouse-managed-postgres);
this page has the commands.

Nothing here holds a credential. Every secret goes to a mode-600 file, never to
a command line or a terminal.

Managed ClickHouse is supported for **fresh installs only**. Cloud creates
`Shared` databases, where migration 3 recreates its seven tables instead of
copying them, and does so only when they are empty. Migrating a populated
database needs an `Atomic` one (see
[docs/migrations.md](../../docs/migrations.md#clickhouse-version-precision-upgrade)).

## What was verified, and what was not

Verified live on a ClickHouse Cloud service (version 26.6, AWS us-east-1):

- Creating the service with the flags in step 4.
- `bootstrap-users.sh` against the real `clickhousectl` 1.0.1 and the service: a
  re-run over existing users, 19 statements ok, passwords masked, exit 0. The
  first-create path was run by hand earlier with the same statements.
- DDL and grants through the Query API as `sql_console_admin`.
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

Not verified:

- Running the real `graph migrate` binary against Cloud. The Go code that sends
  the probes (`sqlFreshStore`) has only been compiled and unit tested.
- The `graph_migrate` grants were applied and listed with `SHOW GRANTS`, but no
  one logged in as that user and ran a migration with them.
- `ALTER DELETE`, `OPTIMIZE` and lightweight deletes at runtime as the `graph` user.
- Whether `graph` can set `max_execution_time`.
- PrivateLink.
- Everything about Managed Postgres in step 6 (`bootstrap-postgres.sh`, the IP
  allow-list dance). Running as `graph_migrate` over the native protocol. Its creation flags are as the CLI documents them.
- The exact release asset names in step 1 (placeholders below).

## 1. Install clickhousectl without `curl | sh`

Download the release archive for your platform from builds.clickhouse.com (the
release page of `ClickHouse/clickhousectl` names the file), then verify it before
running anything:

```bash
gh release download <TAG> -R ClickHouse/clickhousectl -p SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS      # shasum -a 256 -c on macOS
gh attestation verify <ARCHIVE> -R ClickHouse/clickhousectl
tar xf <ARCHIVE> && install -m 0755 clickhousectl ~/.local/bin/
clickhousectl telemetry disable                    # optional
```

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

Creating a service needs the Admin role (`organization:create-service`).

```bash
clickhousectl cloud access roles --org <ORG>
clickhousectl cloud access request --org <ORG> --perms role:<ADMIN-ROLE-UUID> \
  --purpose "bootstrap Vulngraph" --key-name vulngraph-bootstrap --json > access-request.json
chmod 600 access-request.json
```

Redirect the output with `--json > file`: it contains the key secret, and the
plain output prints it to the terminal. The CLI also saves the key in
`.clickhouse/credentials.json` in the project root of the directory where you ran
the command (it prints `activeIn`; mode 0600, ignored by its own `.gitignore`).
**Run every later `clickhousectl cloud ...` write, including step 5, from that
directory.** From anywhere else the CLI silently falls back to the read-only
OAuth identity, and the Query API then fails with `SQL error 164 ... Cannot
execute query` naming a JWT identity. The alternative is to pass the key through
`CLICKHOUSE_CLOUD_API_KEY` and `CLICKHOUSE_CLOUD_API_SECRET`. Delete the key in
the console when you are done.

## 4. Create the ClickHouse service

```bash
umask 077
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

Run it from the directory where you requested the key (step 3). If the first
statement fails with "JWT" or "Cannot execute", the script prints that hint.

[`bootstrap-users.sh`](bootstrap-users.sh) runs the statements of
[`grants.sql`](grants.sql), the reference for what each user gets:

```bash
ORG=<ORG> SERVICE=<SERVICE> \
GRAPH_MIGRATE_PASSWORD_FILE=./graph_migrate.pw GRAPH_PASSWORD_FILE=./graph.pw \
  deploy/clickhouse-cloud/bootstrap-users.sh
```

- `DRY_RUN=1` prints the statements with passwords masked and sends nothing.
- A password file that does not exist is created (mode 600) as `Vg<hex28>*Z9`.
  Cloud passwords need at least 12 characters and a special character; `*` is
  safe in a DSN and in a SQL string. An existing file must use only
  `A-Z a-z 0-9 * . _ ~ -` and contain `*`.
- No password is on a command line: each statement is a mode-600 temporary file,
  removed on exit. Server messages are printed with passwords redacted.
- The script stops at the first failing statement and exits non-zero.
- It is safe to re-run (`CREATE USER IF NOT EXISTS`, grants are idempotent), but
  it cannot tell "created" from "already there", and it never changes an
  existing user's password.
- Add `GRAPH_SCANNER_PASSWORD_FILE=...` only with the scanner pod, and run it
  again after the first migration (the table it grants on exists then).
- `bootstrap-users_test.sh` tests the script against a stub `clickhousectl`
  (no password in argv, idempotence, failure, dry run); run it with `bash`.

The database comes out as `Shared`. `ENGINE = Atomic` is refused.
`GRANT ALL` is unsupported, hence the explicit list. `SYSTEM MERGES` cannot be
granted and is not needed: migration 3's fresh-install path uses none of
`SYSTEM`.

## 6. Managed Postgres (not verified end to end)

```bash
umask 077
clickhousectl cloud postgres create --name <NAME> --region us-east-1 --size r6gd.medium \
  --pg-version 18 --ha-type none --ip-allow "<EGRESS-IP>:5432=vulngraph app egress" \
  --tag app=vulngraph --json > postgres.json
clickhousectl cloud postgres get <POSTGRES>        # wait for state: running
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
clickhousectl cloud postgres get <POSTGRES>        # note the rule id of "temp"
# ... run the script below ...
clickhousectl cloud postgres update --postgres <POSTGRES> --remove-ip-allow <RULE-ID>
```

```bash
PG_HOST=<host> PG_ADMIN_PASSWORD_FILE=./pg-admin.pw PG_GRAPH_PASSWORD_FILE=./pg-graph.pw \
  deploy/clickhouse-cloud/bootstrap-postgres.sh
```

[`bootstrap-postgres.sh`](bootstrap-postgres.sh) creates role `graph` and
database `graph` owned by it, idempotently, reading both passwords from files.
It has not been run against a real instance, and has no test.

## 7. DSNs

```
databaseUrl:           postgres://graph:<pw>@<pg-host>:5432/graph?sslmode=require
clickhouseUrl:         clickhouse://graph:<pw>@<ch-host>:9440/graph?secure=true
clickhouseMigrateUrl:  clickhouse://graph_migrate:<pw>@<ch-host>:9440/graph?secure=true
```

- `sslmode=verify-full` needs the instance's CA as `sslrootcert`.
- A generated ClickHouse password (`Vg<hex>*Z9`) needs no escaping. Any other
  special character must be percent-encoded in a DSN.
- The scanner users are only needed with the scanner pod; see
  [deploy/README.md](../README.md#external-datastores).
