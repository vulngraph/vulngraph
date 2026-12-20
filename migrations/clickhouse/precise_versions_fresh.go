package clickhouse

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Managed ClickHouse (ClickHouse Cloud) creates databases with the Shared
// engine, which cannot run the verified copy in rebuildVersion (explicit
// table UUIDs, permanent detach, SYSTEM STOP MERGES). A fresh install has
// nothing to copy, so on any non-Atomic database the seven tables are
// recreated with the target version type, but only once each is proven empty.
// A table that holds data is never dropped: the migration stops instead.

// tableState is everything the emptiness proof reads about one table.
type tableState struct {
	exists           bool
	versionType      string
	columns          []string
	rows             uint64 // count() on the table
	seedRows         uint64 // rows matching the table's migration-1 seed row
	activeParts      uint64
	partRows         uint64 // sum of rows over active parts
	pendingMutations uint64
	dependencies     uint64
}

// freshStore is the database access the fresh-install path needs.
type freshStore interface {
	stagingTables(ctx context.Context) (uint64, error)
	tableState(ctx context.Context, t canonicalTable) (tableState, error)
	exec(ctx context.Context, query string) error
}

func freshInstall(ctx context.Context, s freshStore, engine, target string) error {
	if target != "DateTime64(9)" && target != "DateTime" {
		return fmt.Errorf("precise versions: unsupported target type %q", target)
	}
	if err := refuseCopyLeftovers(ctx, s, engine); err != nil {
		return err
	}
	// Prove every table before changing any, so a populated table later in the
	// list cannot leave earlier ones already dropped and recreated.
	for _, t := range canonicalTables {
		st, err := s.tableState(ctx, t)
		if err != nil {
			return refusal(engine, t.name, fmt.Errorf("inspect: %w", err))
		}
		if err := checkRecreatable(t, st, target); err != nil {
			return refusal(engine, t.name, err)
		}
	}
	for _, t := range canonicalTables {
		if err := recreateEmpty(ctx, s, engine, t, target); err != nil {
			return err
		}
	}
	return nil
}

func refuseCopyLeftovers(ctx context.Context, s freshStore, engine string) error {
	n, err := s.stagingTables(ctx)
	if err != nil {
		return fmt.Errorf("precise versions: staging tables: %w", err)
	}
	if n != 0 {
		return fmt.Errorf("precise versions: database engine %s is not Atomic but %d _vg_m3_ staging table(s) exist from an interrupted copy; "+
			"finish that copy on an Atomic database; do not drop them", engine, n)
	}
	return nil
}

// recreateEmpty re-reads the table's state immediately before the DROP, so
// the emptiness proof and the drop are not separated by anything but the
// function body.
func recreateEmpty(ctx context.Context, s freshStore, engine string, t canonicalTable, target string) error {
	st, err := s.tableState(ctx, t)
	if err != nil {
		return refusal(engine, t.name, fmt.Errorf("inspect: %w", err))
	}
	if !st.exists {
		return createCanonical(ctx, s, t, target)
	}
	if st.versionType == target {
		return seedIfEmpty(ctx, s, t, st)
	}
	if err := checkRecreatable(t, st, target); err != nil {
		return refusal(engine, t.name, err)
	}
	if err := s.exec(ctx, "DROP TABLE "+ident(t.name)+" SYNC"); err != nil {
		return fmt.Errorf("drop %s: %w", t.name, err)
	}
	return createCanonical(ctx, s, t, target)
}

func createCanonical(ctx context.Context, s freshStore, t canonicalTable, target string) error {
	if err := s.exec(ctx, t.createSQL(target)); err != nil {
		return fmt.Errorf("create %s: %w", t.name, err)
	}
	if t.seed == "" {
		return nil
	}
	if err := s.exec(ctx, t.seed); err != nil {
		return fmt.Errorf("seed %s: %w", t.name, err)
	}
	return nil
}

// seedIfEmpty finishes a run that stopped between CREATE and the seed insert.
func seedIfEmpty(ctx context.Context, s freshStore, t canonicalTable, st tableState) error {
	if t.seed == "" || st.rows != 0 {
		return nil
	}
	if err := s.exec(ctx, t.seed); err != nil {
		return fmt.Errorf("seed %s: %w", t.name, err)
	}
	return nil
}

// checkRecreatable is the emptiness proof. A table that exists must be one
// the migration may drop: the expected columns, no pending mutations or
// dependent views, and no data beyond its migration-1 seed row, as counted by
// both the table and its active parts. A table that does not exist holds
// nothing, so it only needs creating. Every unknown is a refusal.
func checkRecreatable(t canonicalTable, st tableState, target string) error {
	if !st.exists || st.versionType == target {
		return nil
	}
	other := "DateTime"
	if target == "DateTime" {
		other = "DateTime64(9)"
	}
	if st.versionType != other {
		return fmt.Errorf("version column %s has type %q, expected %s or %s", t.column, st.versionType, other, target)
	}
	if !slices.Equal(sortedCopy(st.columns), sortedCopy(t.columns)) {
		return fmt.Errorf("columns %v differ from the expected %v", st.columns, t.columns)
	}
	if st.pendingMutations != 0 {
		return fmt.Errorf("%d pending mutation(s)", st.pendingMutations)
	}
	if st.dependencies != 0 {
		return errors.New("dependent views or tables exist")
	}
	if st.partRows != st.rows {
		return fmt.Errorf("count() reports %d row(s) but active parts hold %d", st.rows, st.partRows)
	}
	if st.rows == 0 {
		if st.activeParts != 0 {
			return fmt.Errorf("count() reports no rows but %d active part(s) exist", st.activeParts)
		}
		return nil
	}
	if t.seed != "" && st.rows == 1 && st.seedRows == 1 {
		return nil
	}
	return fmt.Errorf("holds %d row(s)", st.rows)
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

func refusal(engine, table string, cause error) error {
	return fmt.Errorf("precise versions: database engine %s is not Atomic, and table %s cannot be proven empty (%w); "+
		"the version-column copy needs an Atomic database, the fresh-install path only recreates empty tables, "+
		"and these tables hold data or could not be checked, so do not drop them blindly", engine, table, cause)
}

type probe struct {
	query string
	args  []any
	dest  []any
}

type sqlFreshStore struct{ db *sql.DB }

func (s sqlFreshStore) exec(ctx context.Context, query string) error { return exec(ctx, s.db, query) }

func (s sqlFreshStore) stagingTables(ctx context.Context) (uint64, error) {
	var n uint64
	err := s.db.QueryRowContext(ctx, `SELECT count() FROM system.tables WHERE database=currentDatabase() AND startsWith(name, '_vg_m3_')`).Scan(&n)
	return n, err
}

func (s sqlFreshStore) tableState(ctx context.Context, t canonicalTable) (tableState, error) {
	var st tableState
	var exists uint64
	if err := s.db.QueryRowContext(ctx, `SELECT count() FROM system.tables WHERE database=currentDatabase() AND name=?`, t.name).Scan(&exists); err != nil {
		return st, err
	}
	if exists == 0 {
		return st, nil
	}
	st.exists = true
	rows, err := s.db.QueryContext(ctx, `SELECT name, type FROM system.columns WHERE database=currentDatabase() AND table=? ORDER BY position`, t.name)
	if err != nil {
		return st, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			return st, err
		}
		st.columns = append(st.columns, name)
		if name == t.column {
			st.versionType = typ
		}
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	table := ident(t.name)
	queries := []probe{
		{"SELECT count() FROM " + table, nil, []any{&st.rows}},
		{`SELECT count(), sum(rows) FROM system.parts WHERE database=currentDatabase() AND table=? AND active`, []any{t.name}, []any{&st.activeParts, &st.partRows}},
		{`SELECT count() FROM system.mutations WHERE database=currentDatabase() AND table=? AND NOT is_done`, []any{t.name}, []any{&st.pendingMutations}},
		{`SELECT toUInt64(length(dependencies_table)+length(loading_dependent_table)) FROM system.tables WHERE database=currentDatabase() AND name=?`, []any{t.name}, []any{&st.dependencies}},
	}
	if t.seedWhere != "" {
		queries = append(queries, probe{"SELECT count() FROM " + table + " WHERE " + t.seedWhere, nil, []any{&st.seedRows}})
	}
	for _, q := range queries {
		if err := s.db.QueryRowContext(ctx, q.query, q.args...).Scan(q.dest...); err != nil {
			return st, fmt.Errorf("%s: %w", strings.SplitN(q.query, " FROM", 2)[0], err)
		}
	}
	return st, nil
}
