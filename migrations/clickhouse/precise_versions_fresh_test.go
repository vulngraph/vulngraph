package clickhouse

import (
	"context"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStore answers tableState from a script per table (the last entry repeats
// once a script is used up) and records every statement it is asked to run.
type fakeStore struct {
	staging, detached uint64
	states            map[string][]tableState
	calls             map[string]int
	stateErr          map[string]error
	execErr           error
	execs             []string
}

func (f *fakeStore) leftovers(context.Context) (uint64, uint64, error) {
	return f.staging, f.detached, nil
}

func (f *fakeStore) tableState(_ context.Context, t canonicalTable) (tableState, error) {
	if err := f.stateErr[t.name]; err != nil {
		return tableState{}, err
	}
	script := f.states[t.name]
	i := f.calls[t.name]
	f.calls[t.name]++
	return script[min(i, len(script)-1)], nil
}

func (f *fakeStore) exec(_ context.Context, q string) error {
	f.execs = append(f.execs, q)
	return f.execErr
}

func emptyState(t canonicalTable, versionType string) tableState {
	return tableState{exists: true, engine: "ReplacingMergeTree", versionType: versionType, columns: slices.Clone(t.columns)}
}

func seededState(t canonicalTable, versionType string) tableState {
	st := emptyState(t, versionType)
	st.rows, st.seedRows, st.activeParts, st.partRows = 1, 1, 1, 1
	return st
}

// freshInstallStore returns a store where every table is an empty table with
// the old DateTime version column (sync_state holds its seed row).
func freshInstallStore() *fakeStore {
	f := &fakeStore{states: map[string][]tableState{}, calls: map[string]int{}, stateErr: map[string]error{}}
	for _, t := range canonicalTables {
		if t.seed != "" {
			f.states[t.name] = []tableState{seededState(t, "DateTime")}
		} else {
			f.states[t.name] = []tableState{emptyState(t, "DateTime")}
		}
	}
	return f
}

func tableByName(t *testing.T, name string) canonicalTable {
	t.Helper()
	for _, c := range canonicalTables {
		if c.name == name {
			return c
		}
	}
	require.FailNow(t, "no canonical table "+name)
	return canonicalTable{}
}

func dropped(execs []string) []string {
	var out []string
	for _, e := range execs {
		if strings.HasPrefix(e, "DROP TABLE") {
			out = append(out, e)
		}
	}
	return out
}

func TestFreshInstall_RecreatesEveryEmptyTable(t *testing.T) {
	f := freshInstallStore()
	require.NoError(t, freshInstall(context.Background(), f, "Shared", "DateTime64(9)"))

	var want []string
	for _, c := range canonicalTables {
		want = append(want, "DROP TABLE "+ident(c.name)+" SYNC", c.createSQL("DateTime64(9)"))
		if c.seed != "" {
			want = append(want, c.seed)
		}
	}
	assert.Equal(t, want, f.execs)
	assert.Len(t, dropped(f.execs), len(versionColumns))
}

func TestFreshInstall_DownDirection(t *testing.T) {
	f := freshInstallStore()
	for _, c := range canonicalTables {
		st := f.states[c.name][0]
		st.versionType = "DateTime64(9)"
		f.states[c.name] = []tableState{st}
	}
	require.NoError(t, freshInstall(context.Background(), f, "Shared", "DateTime"))
	assert.Len(t, dropped(f.execs), len(canonicalTables))
	assert.Contains(t, f.execs, tableByName(t, "sync_state").createSQL("DateTime"))
}

func TestFreshInstall_RefusesWithoutProofAndDropsNothing(t *testing.T) {
	tests := []struct {
		name  string
		table string
		edit  func(*tableState)
		want  string
	}{
		{"rows", "findings", func(s *tableState) { s.rows, s.partRows, s.activeParts = 3, 3, 1 }, "holds 3 row"},
		{"rows without parts", "assets", func(s *tableState) { s.rows = 1 }, "active parts hold 0"},
		{"parts without rows", "assets", func(s *tableState) { s.partRows, s.activeParts = 1, 1 }, "count() reports 0 row(s)"},
		{"empty active part", "signals", func(s *tableState) { s.activeParts = 1 }, "active part"},
		{"pending mutation", "beliefs", func(s *tableState) { s.pendingMutations = 1 }, "pending mutation"},
		{"dependent view", "graph_edges", func(s *tableState) { s.dependencies = 1 }, "dependent"},
		{"column drift", "phishing_candidates", func(s *tableState) { s.columns = s.columns[1:] }, "differ"},
		{"unknown version type", "assets", func(s *tableState) { s.versionType = "String" }, "has type"},
		{"empty version type", "assets", func(s *tableState) { s.versionType = "" }, "has type"},
		{"wrong engine", "findings", func(s *tableState) { s.engine = "MergeTree" }, "engine"},
		{"empty engine", "findings", func(s *tableState) { s.engine = "" }, "engine"},
		{"sync_state bumped", "sync_state", func(s *tableState) { s.seedRows = 0 }, "holds 1 row"},
		{"sync_state two rows", "sync_state", func(s *tableState) { s.rows, s.partRows = 2, 2 }, "holds 2 row"},
		{"sync_state seed matched twice", "sync_state", func(s *tableState) { s.seedRows = 2 }, "holds 1 row"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := freshInstallStore()
			st := f.states[tt.table][0]
			tt.edit(&st)
			f.states[tt.table] = []tableState{st}

			err := freshInstall(context.Background(), f, "Shared", "DateTime64(9)")

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			assert.Contains(t, err.Error(), "needs an Atomic database")
			assert.Contains(t, err.Error(), "do not drop them blindly")
			assert.Empty(t, f.execs, "nothing may be changed when any table fails the proof")
		})
	}
}

func TestFreshInstall_InspectFailureIsARefusal(t *testing.T) {
	f := freshInstallStore()
	f.stateErr["findings"] = errors.New("permission denied on system.parts")
	err := freshInstall(context.Background(), f, "Shared", "DateTime64(9)")
	require.ErrorContains(t, err, "permission denied")
	assert.Empty(t, f.execs)
}

func TestFreshInstall_RefusesStagingTables(t *testing.T) {
	f := freshInstallStore()
	f.staging = 2
	err := freshInstall(context.Background(), f, "Shared", "DateTime64(9)")
	require.ErrorContains(t, err, "staging table")
	assert.Empty(t, f.execs)
}

func TestFreshInstall_AcceptsTheSharedEngineName(t *testing.T) {
	f := freshInstallStore()
	for _, c := range canonicalTables {
		st := f.states[c.name][0]
		st.engine = "SharedReplacingMergeTree"
		f.states[c.name] = []tableState{st}
	}
	require.NoError(t, freshInstall(context.Background(), f, "Shared", "DateTime64(9)"))
	assert.Len(t, dropped(f.execs), len(canonicalTables))
}

func TestFreshInstall_RefusesDetachedTables(t *testing.T) {
	f := freshInstallStore()
	f.detached = 1
	err := freshInstall(context.Background(), f, "Shared", "DateTime64(9)")
	require.ErrorContains(t, err, "detached")
	assert.Empty(t, f.execs)
}

func TestUseFreshInstallOnlyForShared(t *testing.T) {
	for engine, want := range map[string]bool{
		"Shared": true, "Atomic": false, "Ordinary": false, "Lazy": false, "Replicated": false, "": false, "shared": false,
	} {
		assert.Equal(t, want, useFreshInstall(engine), engine)
	}
}

func TestFreshInstall_RejectsUnknownTarget(t *testing.T) {
	f := freshInstallStore()
	require.Error(t, freshInstall(context.Background(), f, "Shared", "String"))
	assert.Empty(t, f.execs)
}

// Data written between the up-front proof and a table's DROP must stop that
// DROP; tables already recreated stay recreated.
func TestFreshInstall_RechecksImmediatelyBeforeEachDrop(t *testing.T) {
	f := freshInstallStore()
	grown := emptyState(tableByName(t, "signals"), "DateTime")
	grown.rows, grown.partRows, grown.activeParts = 1, 1, 1
	f.states["signals"] = []tableState{emptyState(tableByName(t, "signals"), "DateTime"), grown}

	err := freshInstall(context.Background(), f, "Shared", "DateTime64(9)")

	require.ErrorContains(t, err, "holds 1 row")
	for _, e := range f.execs {
		assert.NotContains(t, e, "`signals`", "signals must never be dropped or created")
	}
	assert.NotContains(t, dropped(f.execs), "DROP TABLE `beliefs` SYNC")
}

func TestFreshInstall_ResumesAfterACrash(t *testing.T) {
	t.Run("table dropped but not created", func(t *testing.T) {
		f := freshInstallStore()
		f.states["findings"] = []tableState{{}}
		require.NoError(t, freshInstall(context.Background(), f, "Shared", "DateTime64(9)"))
		assert.Contains(t, f.execs, tableByName(t, "findings").createSQL("DateTime64(9)"))
		assert.NotContains(t, f.execs, "DROP TABLE `findings` SYNC")
	})
	t.Run("tables already at the target are left alone", func(t *testing.T) {
		f := freshInstallStore()
		for _, c := range canonicalTables {
			st := emptyState(c, "DateTime64(9)")
			f.states[c.name] = []tableState{st}
		}
		seeded := seededState(tableByName(t, "sync_state"), "DateTime64(9)")
		f.states["sync_state"] = []tableState{seeded}
		require.NoError(t, freshInstall(context.Background(), f, "Shared", "DateTime64(9)"))
		assert.Empty(t, f.execs)
	})
	t.Run("sync_state created but never seeded", func(t *testing.T) {
		f := freshInstallStore()
		f.states["sync_state"] = []tableState{emptyState(tableByName(t, "sync_state"), "DateTime64(9)")}
		require.NoError(t, freshInstall(context.Background(), f, "Shared", "DateTime64(9)"))
		assert.Equal(t, []string{tableByName(t, "sync_state").seed}, seedStatements(f.execs))
		assert.NotContains(t, f.execs, "DROP TABLE `sync_state` SYNC")
	})
}

func seedStatements(execs []string) []string {
	var out []string
	for _, e := range execs {
		if strings.HasPrefix(e, "INSERT INTO") {
			out = append(out, e)
		}
	}
	return out
}

func TestFreshInstall_ExecFailureStops(t *testing.T) {
	f := freshInstallStore()
	f.execErr = errors.New("boom")
	err := freshInstall(context.Background(), f, "Shared", "DateTime64(9)")
	require.ErrorContains(t, err, "drop assets")
	assert.Len(t, f.execs, 1)
}

func TestVersionColumnsMatchCanonicalTables(t *testing.T) {
	require.Len(t, canonicalTables, len(versionColumns))
	for i, c := range versionColumns {
		assert.Equal(t, c.table, canonicalTables[i].name)
		assert.Equal(t, c.column, canonicalTables[i].column)
		assert.Contains(t, canonicalTables[i].columns, c.column)
	}
}

// sqlStatements returns the statements of a migration file with comments
// removed, split on semicolons (no statement here contains one).
func sqlStatements(t *testing.T, file string) []string {
	t.Helper()
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		kept = append(kept, line)
	}
	var out []string
	for _, s := range strings.Split(strings.Join(kept, "\n"), ";") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func squash(s string) string {
	return strings.NewReplacer(" ", "", "\n", "", "\t", "", "`", "").Replace(s)
}

var columnLine = regexp.MustCompile(`^ {4}(\w+) `)

// The canonical definitions rendered with the original DateTime type must be
// exactly what migrations 1 and 2 create.
func TestCanonicalTablesMatchMigrations(t *testing.T) {
	created := map[string]string{}
	var seeds []string
	for _, s := range sqlStatements(t, "00001_init.sql") {
		if m := regexp.MustCompile(`^CREATE TABLE (\w+) `).FindStringSubmatch(s); m != nil {
			created[m[1]] = s
		}
		if strings.HasPrefix(s, "INSERT INTO") {
			seeds = append(seeds, s)
		}
	}
	index := regexp.MustCompile(`ADD INDEX IF NOT EXISTS (idx_edge_type edge_type TYPE set\(128\) GRANULARITY 1)`).
		FindStringSubmatch(strings.Join(sqlStatements(t, "00002_graph_edge_type_index.sql"), ";"))
	require.NotNil(t, index)

	for _, c := range canonicalTables {
		t.Run(c.name, func(t *testing.T) {
			want, ok := created[c.name]
			require.True(t, ok, "00001_init.sql does not create %s", c.name)
			got := c.createSQL("DateTime")
			if c.name == "graph_edges" {
				require.Contains(t, got, "INDEX "+index[1])
				got = strings.Replace(got, ",\n    INDEX "+index[1], "", 1)
			}
			assert.Equal(t, squash(want), squash(got))

			var columns []string
			for _, line := range strings.Split(want, "\n") {
				if m := columnLine.FindStringSubmatch(line); m != nil && m[1] != "INDEX" {
					columns = append(columns, m[1])
				}
			}
			assert.Equal(t, columns, c.columns)
			assert.Contains(t, c.columns, c.column)
		})
	}

	for _, c := range canonicalTables {
		if c.seed != "" {
			assert.Contains(t, seeds, c.seed)
			assert.Equal(t, 1, strings.Count(c.seed, "VALUES"))
		}
	}
	assert.Len(t, seeds, 1, "a new seed row in migration 1 must be in the canonical definitions")
}

// Every table whose TTL is on the version column must convert it for
// DateTime64(9), and the others must not change.
func TestCanonicalCreateSQLAppliesTarget(t *testing.T) {
	sync := tableByName(t, "sync_state")
	assert.Contains(t, sync.createSQL("DateTime64(9)"), "updated_at DateTime64(9) DEFAULT now64(9)")
	assert.Contains(t, sync.createSQL("DateTime"), "updated_at DateTime DEFAULT now()")
	assert.Contains(t, tableByName(t, "phishing_candidates").createSQL("DateTime64(9)"), "synced_at        DateTime64(9) DEFAULT now64(9)")
	assert.Contains(t, tableByName(t, "beliefs").createSQL("DateTime64(9)"), "created_at        DateTime64(9),")

	versionTTL := 0
	for _, c := range canonicalTables {
		old, wide := ttlLine(t, c.createSQL("DateTime")), ttlLine(t, c.createSQL("DateTime64(9)"))
		if strings.HasPrefix(old, "TTL "+c.column+" + ") {
			versionTTL++
			assert.Equal(t, strings.Replace(old, "TTL "+c.column, "TTL toDateTime("+c.column+")", 1), wide, c.name)
		} else {
			assert.Equal(t, old, wide, c.name)
		}
		assert.NotContains(t, c.createSQL("DateTime64(9)"), "@", c.name)
	}
	assert.Equal(t, 3, versionTTL, "graph_edges, sync_state and findings have a TTL on the version column")
}

func ttlLine(t *testing.T, ddl string) string {
	t.Helper()
	for _, line := range strings.Split(ddl, "\n") {
		if strings.HasPrefix(line, "TTL ") {
			return line
		}
	}
	require.FailNow(t, "no TTL line in "+ddl)
	return ""
}

var paddedColumn = regexp.MustCompile(`^    (\w+) +(\S.*)$`)

// showCreate renders a migration DDL the way SHOW CREATE TABLE prints it:
// backticked column names, single spaces, "(" on its own line.
func showCreate(name, ddl string) string {
	var out []string
	for _, line := range strings.Split(ddl, "\n") {
		if m := paddedColumn.FindStringSubmatch(line); m != nil && m[1] != "INDEX" {
			line = "    " + ident(m[1]) + " " + m[2]
		}
		out = append(out, line)
	}
	joined := strings.Join(out, "\n")
	return strings.Replace(joined, "CREATE TABLE "+ident(name)+" (", "CREATE TABLE default."+ident(name)+"\n(", 1)
}

// The fresh-install DDL and the DDL the Atomic copy builds from SHOW CREATE
// must create the same table, so both paths end in the same schema.
func TestFreshDDLEqualsAtomicCopyDDL(t *testing.T) {
	for _, c := range canonicalTables {
		t.Run(c.name, func(t *testing.T) {
			m := copyMarker{Table: c.name, Column: c.column, Target: "DateTime64(9)", CopyUUID: "00000000-0000-4000-8000-000000000000"}
			atomic, err := copyDDL(showCreate(c.name, c.createSQL("DateTime")), "copy", m)
			require.NoError(t, err)
			atomic = atomic[strings.Index(atomic, "\n("):strings.LastIndex(atomic, "\nCOMMENT ")]
			fresh := c.createSQL("DateTime64(9)")
			fresh = fresh[strings.Index(fresh, " ("):]
			assert.Equal(t, squash(atomic), squash(fresh))
		})
	}
}

// The seed's WHERE must select exactly the row the seed inserts.
func TestSeedPredicateMatchesSeed(t *testing.T) {
	for _, c := range canonicalTables {
		if c.seed == "" {
			assert.Empty(t, c.seedWhere, c.name)
			continue
		}
		m := regexp.MustCompile(`^INSERT INTO ` + c.name + ` \((.*)\) VALUES \((.*)\)$`).FindStringSubmatch(c.seed)
		require.NotNil(t, m, c.seed)
		cols, vals := strings.Split(m[1], ", "), strings.Split(m[2], ", ")
		require.Len(t, vals, len(cols))
		var preds []string
		for i := range cols {
			preds = append(preds, cols[i]+" = "+vals[i])
		}
		assert.Equal(t, strings.Join(preds, " AND "), c.seedWhere)
	}
}

func TestWrapperRegistersTheSameMigrationAsTheReleasedOne(t *testing.T) {
	released, wrapper := PreciseVersions(), PreciseVersionsWithFreshInstall()
	assert.Equal(t, released.Version, wrapper.Version)
	assert.Equal(t, released.Source, wrapper.Source)
	assert.Equal(t, released.Type, wrapper.Type)
	assert.Equal(t, "00003_precise_versions.go", wrapper.Source)
}

// The proof's probes are pinned verbatim: dropping the sequential consistency
// setting or loosening a probe must fail here, not on a Shared database.
func TestTableProbesArePinned(t *testing.T) {
	var st tableState
	var got []string
	for _, p := range tableProbes(tableByName(t, "sync_state"), &st) {
		got = append(got, p.query)
	}
	assert.Equal(t, []string{
		"SELECT count() FROM `sync_state` SETTINGS select_sequential_consistency=1",
		"SELECT count(), sum(rows) FROM system.parts WHERE database=currentDatabase() AND table=? AND active",
		"SELECT count() FROM system.mutations WHERE database=currentDatabase() AND table=? AND NOT is_done",
		"SELECT toUInt64(length(dependencies_table)+length(loading_dependent_table)) FROM system.tables WHERE database=currentDatabase() AND name=?",
		"SELECT count() FROM `sync_state` WHERE key = 'topology_version' AND version = 1 SETTINGS select_sequential_consistency=1",
	}, got)

	got = nil
	for _, p := range tableProbes(tableByName(t, "graph_edges"), &st) {
		got = append(got, p.query)
	}
	assert.Len(t, got, 4, "only a table with a seed has the seed probe")
	assert.Equal(t, "SELECT count() FROM `graph_edges` SETTINGS select_sequential_consistency=1", got[0])
}
