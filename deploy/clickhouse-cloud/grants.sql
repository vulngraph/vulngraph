-- Users and grants for Vulngraph on ClickHouse Cloud, one statement per line.
-- bootstrap-users.sh runs exactly these statements, one per Query API call,
-- replacing the __..._PASSWORD__ placeholders from password files. Lines that
-- start with "--" are comments; "-- @section NAME" starts a section.
--
-- Cloud differences from the bundled chart's files/clickhouse-users.xml:
-- GRANT ALL is unsupported, so graph_migrate gets an explicit list; SYSTEM
-- MERGES cannot be granted by the admin identity and is not needed (migration
-- 3 takes its fresh-install path on a Shared database); CREATE DATABASE
-- yields a Shared database and ENGINE = Atomic is refused.

-- @section base
CREATE DATABASE IF NOT EXISTS graph;
CREATE USER IF NOT EXISTS graph_migrate IDENTIFIED WITH sha256_password BY '__GRAPH_MIGRATE_PASSWORD__' DEFAULT DATABASE graph;
GRANT SHOW, SELECT, INSERT, ALTER, CREATE, DROP, TRUNCATE, OPTIMIZE ON graph.* TO graph_migrate;
GRANT SELECT ON system.detached_tables TO graph_migrate;
GRANT SELECT ON system.mutations TO graph_migrate;
GRANT SELECT ON system.parts TO graph_migrate;
CREATE USER IF NOT EXISTS graph IDENTIFIED WITH sha256_password BY '__GRAPH_PASSWORD__' DEFAULT DATABASE graph;
GRANT SELECT, INSERT ON graph.* TO graph;
GRANT ALTER DELETE ON graph.assets TO graph;
GRANT ALTER DELETE ON graph.graph_edges TO graph;
GRANT ALTER DELETE ON graph.asset_finding_risk TO graph;
GRANT ALTER DELETE ON graph.asset_risk_publications TO graph;
GRANT OPTIMIZE ON graph.graph_edges TO graph;
GRANT OPTIMIZE ON graph.signals TO graph;
GRANT OPTIMIZE ON graph.beliefs TO graph;
GRANT OPTIMIZE ON graph.findings TO graph;
GRANT OPTIMIZE ON graph.assets TO graph;
GRANT SELECT ON system.parts TO graph;
GRANT SELECT ON system.projection_parts TO graph;

-- @section scanner
-- Only with the scanner pod. The table exists once migrate has run, so run
-- this section after the first migration.
CREATE USER IF NOT EXISTS graph_scanner IDENTIFIED WITH sha256_password BY '__GRAPH_SCANNER_PASSWORD__' DEFAULT DATABASE graph;
GRANT SELECT ON graph.goose_db_version TO graph_scanner;
