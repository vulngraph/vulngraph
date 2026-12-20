package clickhouse

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/db"
)

// Managed ClickHouse (ClickHouse Cloud) creates databases with the Shared
// engine, which cannot run the verified copy in rebuildVersion (explicit
// table UUIDs, permanent detach, SYSTEM STOP MERGES). A fresh install has
// nothing to copy, so on a Shared database (and only there; every other engine
// keeps rebuildVersions' refusal) the seven tables are recreated with the
// target version type, but only once each is proven empty. A table that holds
// data is never dropped: the migration stops instead. A table that fails the
// proof after earlier tables were recreated leaves those earlier tables
// recreated; they were proven empty, so nothing is lost.

// useFreshInstall is the dispatch rule of the migration registered by
// PreciseVersionsWithFreshInstall.
func useFreshInstall(engine string) bool { return engine == "Shared" }

// Replicated and shared storage can serve a read from a replica that has not
// seen the newest parts. select_sequential_consistency makes the row counts
// wait for them, so a row inserted just before the migration cannot hide.
// It changes reads of replicated MergeTree storage only; the system.* probes
// read in-memory part metadata and are not given it (on a Shared database that
// metadata may lag, which is why count() and the parts must agree).
const sequentially = " SETTINGS select_sequential_consistency=1"

// replacingEngines are the engines the canonical tables may carry: the plain
// name on Atomic and the name Cloud reports for it.
var replacingEngines = []string{"ReplacingMergeTree", "SharedReplacingMergeTree"}

// tableState is everything the emptiness proof reads about one table.
type tableState struct {
	exists           bool
	engine           string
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
	leftovers(ctx context.Context) (staging, detached uint64, err error)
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
	staging, detached, err := s.leftovers(ctx)
	if err != nil {
		return fmt.Errorf("precise versions: staging and detached tables: %w", err)
	}
	if staging != 0 {
		return fmt.Errorf("precise versions: database engine %s is not Atomic but %d _vg_m3_ staging table(s) exist from an interrupted copy; "+
			"finish that copy on an Atomic database; do not drop them", engine, staging)
	}
	if detached != 0 {
		return fmt.Errorf("precise versions: database engine %s is not Atomic but %d migration or _vg_m3_ table(s) are detached; "+
			"a detached table may hold data, so attach or inspect it first; do not drop anything blindly", engine, detached)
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
	// A table already at the target type is intentionally not inspected: it is
	// never dropped, so a resume only has to finish the seed.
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
// the migration may drop: a replacing engine, the opposite version type, the
// expected columns, no pending mutations or dependent views, and no data
// beyond its migration-1 seed row. The row count and the active parts must
// agree and the parts must hold no rows, which is also a consistency check
// between the two reads. A table that does not exist holds nothing, so it only
// needs creating. Every unknown is a refusal.
func checkRecreatable(t canonicalTable, st tableState, target string) error {
	if !st.exists || st.versionType == target {
		return nil
	}
	other := "DateTime"
	if target == "DateTime" {
		other = "DateTime64(9)"
	}
	if !slices.Contains(replacingEngines, st.engine) {
		return fmt.Errorf("engine %q is not ReplacingMergeTree or SharedReplacingMergeTree", st.engine)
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

func (s sqlFreshStore) leftovers(ctx context.Context) (staging, detached uint64, err error) {
	if err = s.db.QueryRowContext(ctx, `SELECT count() FROM system.tables WHERE database=currentDatabase() AND startsWith(name, '_vg_m3_')`).Scan(&staging); err != nil {
		return 0, 0, err
	}
	names := make([]string, len(canonicalTables))
	for i, t := range canonicalTables {
		names[i] = t.name
	}
	in, args := db.CHIn(names)
	err = s.db.QueryRowContext(ctx, `SELECT count() FROM system.detached_tables WHERE database=currentDatabase() AND (table IN (`+in+`) OR startsWith(table, '_vg_m3_'))`, args...).Scan(&detached)
	return staging, detached, err
}

func (s sqlFreshStore) tableState(ctx context.Context, t canonicalTable) (tableState, error) {
	var st tableState
	err := s.db.QueryRowContext(ctx, `SELECT engine FROM system.tables WHERE database=currentDatabase() AND name=?`, t.name).Scan(&st.engine)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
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
	queries := tableProbes(t, &st)
	for _, q := range queries {
		if err := s.db.QueryRowContext(ctx, q.query, q.args...).Scan(q.dest...); err != nil {
			return st, fmt.Errorf("%s: %w", strings.SplitN(q.query, " FROM", 2)[0], err)
		}
	}
	return st, nil
}

// tableProbes are the count and metadata reads of the emptiness proof, in the
// order they run. Only the two reads of the table itself carry the sequential
// consistency setting; see sequentially.
func tableProbes(t canonicalTable, st *tableState) []probe {
	table := ident(t.name)
	probes := []probe{
		{"SELECT count() FROM " + table + sequentially, nil, []any{&st.rows}},
		{`SELECT count(), sum(rows) FROM system.parts WHERE database=currentDatabase() AND table=? AND active`, []any{t.name}, []any{&st.activeParts, &st.partRows}},
		{`SELECT count() FROM system.mutations WHERE database=currentDatabase() AND table=? AND NOT is_done`, []any{t.name}, []any{&st.pendingMutations}},
		{`SELECT toUInt64(length(dependencies_table)+length(loading_dependent_table)) FROM system.tables WHERE database=currentDatabase() AND name=?`, []any{t.name}, []any{&st.dependencies}},
	}
	if t.seedWhere != "" {
		probes = append(probes, probe{"SELECT count() FROM " + table + " WHERE " + t.seedWhere + sequentially, nil, []any{&st.seedRows}})
	}
	return probes
}
