package clickhouse

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ClickHouse 26.3 up to 26.8.36.2 (upstream issue 127270, introduced by PR
// 98410, fixed by PR 123999 and its 26.8 backport PR 127394) prunes parts
// wrongly when a DateTime64 column is compared with `<` or `>` against a bound
// of another type: `t < toDateTime('15:13:00')` is evaluated as
// `t <= 15:12:59`, so a part whose minimum is 15:12:59.5 is skipped although it
// holds matching rows. Primary key, partition, minmax index and (automatic)
// statistics pruning are all affected, for SELECT and DELETE alike, so every
// DateTime64 column is exposed, not only key columns. `<=`, `>=` and `=` are
// not affected (but `NOT (t <= b)` is a strict comparison), nor is a filter on
// an aggregated value (HAVING, or an outer WHERE over a GROUP BY alias), which
// no part pruning sees.
//
// The safe form binds the bound as a DateTime64 of the column's precision:
// fromUnixTimestamp64Nano(toInt64(?)) for a Go time.Time (clickhouse-go binds a
// bare time.Time `?` as a whole-second toDateTime), toDateTime64(now(), 9) for
// the clock, toDateTime64('…', 3) for a literal.

// strictBoundExempt lists, by repo-relative file, column and operator, the
// strict comparisons the guard flags that are not ClickHouse part-pruning
// filters, each with a reason.
var strictBoundExempt = map[string]string{
	"internal/jobs/imagevuln_cursor.go: scanned_at <": "pruneOrphanedImageScans is a Postgres DELETE on image_scan_state, not the ClickHouse image tables",
	"internal/jobs/enqueue_changes.go: created_at >":  "a River job-list filter on Postgres river_job.created_at",
}

// dt64Columns maps a DateTime64 column name to the precision it has in each
// table that declares it.
type dt64Columns map[string]map[string]int

var (
	sqlComment    = regexp.MustCompile(`--[^\n]*`)
	statementHead = regexp.MustCompile(`(?is)^\s*(?:CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?|ALTER\s+TABLE)\s+(?:\w+\.)?` + "`?" + `(\w+)`)
	dt64Decl      = regexp.MustCompile(`\b(\w+)\s+(?:Nullable\(\s*)?DateTime64\(\s*(\d)\s*(?:,\s*'[^']*'\s*)?\)`)
	dt64Mention   = regexp.MustCompile(`(?:^|[^\w])DateTime64\b`)
)

// parseDateTime64Columns reads the DateTime64 column declarations of the given
// SQL migrations by table. Every DateTime64 type in them must be read: one the
// parser cannot attribute to a table and column fails, rather than leaving a
// column unguarded.
func parseDateTime64Columns(files map[string]string) (dt64Columns, error) {
	cols := dt64Columns{}
	for name, body := range files {
		for _, stmt := range strings.Split(sqlComment.ReplaceAllString(body, ""), ";") {
			mentions := dt64Mention.FindAllStringIndex(stmt, -1)
			if len(mentions) == 0 {
				continue
			}
			head := statementHead.FindStringSubmatch(stmt)
			if head == nil {
				return nil, fmt.Errorf("%s: a DateTime64 type outside CREATE TABLE or ALTER TABLE: %.80s", name, strings.TrimSpace(stmt))
			}
			decls := dt64Decl.FindAllStringSubmatchIndex(stmt, -1)
			for _, m := range mentions {
				covered := false
				for _, d := range decls {
					covered = covered || (m[1] > d[0] && m[1] <= d[1])
				}
				if !covered {
					return nil, fmt.Errorf("%s: table %s: cannot read the DateTime64 declaration at %.60q", name, head[1], stmt[m[0]:])
				}
			}
			for _, d := range decls {
				p, _ := strconv.Atoi(stmt[d[4]:d[5]])
				cols.add(head[1], stmt[d[2]:d[3]], p)
			}
		}
	}
	return cols, nil
}

func (c dt64Columns) add(table, column string, precision int) {
	if c[column] == nil {
		c[column] = map[string]int{}
	}
	c[column][table] = precision
}

// dateTime64Columns reads every DateTime64 column the ClickHouse migrations
// declare, plus the version columns migration 3 widens to DateTime64(9).
func dateTime64Columns(t *testing.T) dt64Columns {
	t.Helper()
	paths, err := filepath.Glob("*.sql")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	files := map[string]string{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		files[p] = string(b)
	}
	cols, err := parseDateTime64Columns(files)
	require.NoError(t, err)
	for _, c := range versionColumns {
		cols.add(c.table, c.column, 9)
	}
	return cols
}

var tableRef = regexp.MustCompile("(?i)\\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\\s+(?:\\w+\\.)?`?(\\w+)")

// precisionFor is the one precision a constant bound on col must carry in sql:
// the column's precision in the tables sql names that declare it, or in every
// table when sql names none of them. ok is false when those tables disagree,
// so no single bound is safe and any constant is flagged.
func (c dt64Columns) precisionFor(col, sql string) (precision int, ok bool) {
	tables := map[string]int{}
	for _, m := range tableRef.FindAllStringSubmatch(sql, -1) {
		if p, declared := c[col][m[1]]; declared {
			tables[m[1]] = p
		}
	}
	if len(tables) == 0 {
		tables = c[col]
	}
	precision = -2
	for _, p := range tables {
		if precision != -2 && p != precision {
			return 0, false
		}
		precision = p
	}
	return precision, precision >= 0
}

// boundViolation is one flagged comparison: key is the column and operator
// (what strictBoundExempt names), text the comparison as written.
type boundViolation struct{ key, text string }

const colRefPattern = "(?:[`\"]?\\w+[`\"]?\\.)?[`\"]?(%s)[`\"]?"

// strictBoundViolations returns the strict comparisons in one SQL text whose
// DateTime64 column meets a constant bound of another type or precision.
func strictBoundViolations(sql string, cols dt64Columns) []boundViolation {
	names := make([]string, 0, len(cols))
	for c := range cols {
		names = append(names, c)
	}
	sort.Strings(names)
	ref := fmt.Sprintf(colRefPattern, strings.Join(names, "|"))
	direct := regexp.MustCompile("(?:^|[^\\w.`\"])" + ref + `\s*([<>]=?)`)
	negated := regexp.MustCompile(`(?i)\bNOT\s*\(?\s*` + ref + `\s*([<>]=)`)
	tuple := regexp.MustCompile(`\(\s*` + ref + `\s*,[^()]*\)\s*([<>])\s*\(`)
	reversed := regexp.MustCompile(`([<>]=?)\s*` + ref + `(?:[^\w.(` + "`\"" + `]|$)`)
	aliases := sqlAliases(sql)

	var out []boundViolation
	flag := func(key, text string) {
		if len(text) > 80 {
			text = text[:80]
		}
		out = append(out, boundViolation{key, strings.Join(strings.Fields(text), " ")})
	}
	check := func(col, key, operand, text string) {
		p, constant := operandPrecision(operand, aliases)
		if !constant {
			return
		}
		if want, ok := cols.precisionFor(col, sql); !ok || p != want {
			flag(key, text)
		}
	}
	strict := func(op string, at int) bool {
		return len(op) == 1 && (at >= len(sql) || !strings.ContainsRune("=<>", rune(sql[at])))
	}
	for _, m := range direct.FindAllStringSubmatchIndex(sql, -1) {
		col, op := sql[m[2]:m[3]], sql[m[4]:m[5]]
		if !strict(op, m[5]) || (m[4] > 0 && sql[m[4]-1] == '-') {
			continue
		}
		check(col, col+" "+op, sql[m[5]:], sql[m[2]:m[5]]+sql[m[5]:])
	}
	for _, m := range negated.FindAllStringSubmatchIndex(sql, -1) {
		col, op := sql[m[2]:m[3]], sql[m[4]:m[5]]
		check(col, "NOT "+col+" "+op, sql[m[5]:], sql[m[0]:])
	}
	for _, m := range tuple.FindAllStringSubmatchIndex(sql, -1) {
		if args := topLevelArgs(sql[m[1]-1:]); len(args) > 0 {
			col, op := sql[m[2]:m[3]], sql[m[4]:m[5]]
			check(col, col+" "+op, args[0], sql[m[0]:m[1]]+args[0])
		}
	}
	for _, m := range reversed.FindAllStringSubmatchIndex(sql, -1) {
		op, col := sql[m[2]:m[3]], sql[m[4]:m[5]]
		if len(op) != 1 || (m[2] > 0 && strings.ContainsRune("=<>!-", rune(sql[m[2]-1]))) {
			continue
		}
		left := operandBefore(sql, m[2])
		check(col, op+" "+col, left, left+" "+op+" "+col)
	}
	return out
}

// TestDateTime64StrictBoundsAreDateTime64 keeps every strict comparison of a
// DateTime64 column in a production query bound by a DateTime64 of the
// column's precision, so no ClickHouse release in the affected range can prune
// away the parts that hold the rows of the bound's last second.
func TestDateTime64StrictBoundsAreDateTime64(t *testing.T) {
	cols := dateTime64Columns(t)
	require.Equal(t, 9, cols["observed_at"]["asset_annotations"], "the column scan is broken")
	require.Equal(t, 3, cols["observed_at"]["runtime_events"], "the column scan is broken")
	require.Equal(t, 9, cols["synced_at"]["graph_edges"], "the column scan is broken")
	root := filepath.Join("..", "..")
	var violations []string
	seen := map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "pkg", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "sqlcgen" || d.Name() == "node_modules" {
					return filepath.SkipDir // Postgres queries
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				for _, v := range strictBoundViolations(s, cols) {
					key := rel + ": " + v.key
					if _, ok := strictBoundExempt[key]; ok {
						seen[key] = true
						continue
					}
					violations = append(violations, rel+": "+v.text)
				}
				return true
			})
			return nil
		})
		require.NoError(t, err)
	}
	require.Empty(t, violations, "a strict comparison of a DateTime64 column against a bound of another type or "+
		"precision: ClickHouse 26.3 to 26.8.36.2 can skip parts holding matching rows (upstream issue 127270). Bind "+
		"the bound as a DateTime64 of the column's precision (fromUnixTimestamp64Nano(toInt64(?)), "+
		"toDateTime64(now(), 9), toDateTime64('…', 3)), or exempt it with a reason in strictBoundExempt")
	for key := range strictBoundExempt {
		require.True(t, seen[key], "strictBoundExempt entry %q matches nothing; remove it", key)
	}
}

// TestStrictBoundViolations pins what the guard flags and what it accepts.
func TestStrictBoundViolations(t *testing.T) {
	cols := dt64Columns{}
	cols.add("graph_edges", "synced_at", 9)
	cols.add("t", "synced_at", 9)
	cols.add("finding_enrichment", "enriched_at", 3)
	cols.add("runtime_events", "observed_at", 3)
	cols.add("asset_annotations", "observed_at", 9)
	for _, tc := range []struct {
		sql  string
		want int
	}{
		{"synced_at > now() - INTERVAL 48 HOUR", 1},
		{"synced_at > toDateTime64(now(), 9) - INTERVAL 48 HOUR", 0},
		{"e.synced_at < ?", 1},
		{"synced_at < fromUnixTimestamp64Nano(toInt64(?))", 0},
		{"synced_at < fromUnixTimestamp64Milli(toInt64(?))", 1},
		{"synced_at < toDateTime('2026-01-01 15:13:00')", 1},
		{"synced_at < toStartOfHour(now())", 1},
		{"synced_at < 1767280380", 1},
		{"synced_at > -1", 1},
		{"synced_at < '2026-01-01 15:13:00'", 1},
		{"synced_at < (now() - INTERVAL 1 DAY)", 1},
		{"synced_at < parseDateTime64BestEffort(?, 9)", 0},
		{"synced_at > NOW() - INTERVAL 1 DAY", 1},
		{"synced_at > CAST(? AS DateTime)", 1},
		{"synced_at > CAST(? AS DateTime64(9))", 0},
		{"synced_at > subtractHours(now(), 1)", 1},
		{"synced_at > dateSub(HOUR, 1, now())", 1},
		{"synced_at > greatest(?, ?)", 1},
		{"synced_at > if(?, now(), now())", 1},
		{"synced_at > CASE WHEN ? THEN now() END", 1},
		{"synced_at > {since:DateTime}", 1},
		{"enriched_at < toDateTime64('2000-01-01 00:00:00', 3)", 0},
		{"enriched_at < toDateTime64('2000-01-01 00:00:00', 9)", 1},
		{"synced_at > now64(9) - INTERVAL 1 HOUR", 0},
		{"synced_at > now64(3)", 1},
		{"synced_at > now64()", 1},
		{"(enriched_at, id) > (fromUnixTimestamp64Milli(toInt64(?)), ?)", 0},
		{"(synced_at, id) < (?, ?)", 1},
		{"? > synced_at", 1},
		{"toDateTime(?) < synced_at", 1},
		{"now() - INTERVAL 1 DAY < synced_at", 1},
		{"WHERE a = 1 AND fromUnixTimestamp(?) < synced_at", 1},
		{"toStartOfHour(now()) < synced_at", 1},
		{"-1 < synced_at", 1},
		{"fromUnixTimestamp64Nano(toInt64(?)) < synced_at", 0},
		{"e.x < synced_at", 0},
		{"WITH now() - INTERVAL 1 DAY AS cutoff SELECT 1 FROM t WHERE synced_at > cutoff", 1},
		{"WITH toDateTime64(now(), 9) - INTERVAL 1 DAY AS cutoff SELECT 1 FROM t WHERE synced_at > cutoff", 0},
		{"WITH recent AS (SELECT 1) SELECT 1 FROM t WHERE synced_at > recent", 0},
		{"`synced_at` > now()", 1},
		{`"e"."synced_at" > now()`, 1},
		{"NOT (synced_at <= now())", 1},
		{"NOT synced_at >= ?", 1},
		{"NOT (synced_at <= toDateTime64(now(), 9))", 0},
		{"synced_at <= toDateTime(?)", 0},
		{"synced_at >= now() - INTERVAL 1 DAY", 0},
		{"synced_at <> toDateTime(0)", 0},
		{"x -> synced_at", 0},
		{"max(synced_at) < now()", 0},
		{"synced_at > (SELECT max(hw.synced_at) FROM t AS hw) - INTERVAL 72 HOUR", 0},
		{"synced_at > high_water - INTERVAL 10 DAY", 0},
		{"last_synced_at < now()", 0},
		{"synced_at > ", 1},
		{"SELECT 1 FROM runtime_events WHERE observed_at > fromUnixTimestamp64Milli(toInt64(?))", 0},
		{"SELECT 1 FROM runtime_events WHERE observed_at > fromUnixTimestamp64Nano(toInt64(?))", 1},
		{"SELECT 1 FROM asset_annotations WHERE observed_at > fromUnixTimestamp64Nano(toInt64(?))", 0},
		{"SELECT 1 FROM asset_annotations WHERE observed_at > fromUnixTimestamp64Milli(toInt64(?))", 1},
		{"observed_at > fromUnixTimestamp64Milli(toInt64(?))", 1},
		{"observed_at > e.x", 0},
	} {
		require.Len(t, strictBoundViolations(tc.sql, cols), tc.want, tc.sql)
	}
}

// TestParseDateTime64Columns pins the column scan: declarations are keyed by
// table, and a DateTime64 type the scan cannot read fails it.
func TestParseDateTime64Columns(t *testing.T) {
	cols, err := parseDateTime64Columns(map[string]string{"a.sql": `
CREATE TABLE a (x DateTime64(3), y Nullable(DateTime64(9)), z DateTime64(6, 'UTC'),
 w DateTime64(3) DEFAULT toDateTime64(0, 3)) ENGINE = MergeTree ORDER BY x;
-- DateTime64(7) in a comment is not a column
ALTER TABLE b MODIFY COLUMN x DateTime64(9) SETTINGS mutations_sync = 2;`})
	require.NoError(t, err)
	require.Equal(t, dt64Columns{
		"x": {"a": 3, "b": 9}, "y": {"a": 9}, "z": {"a": 6}, "w": {"a": 3},
	}, cols)

	for _, bad := range []string{
		"CREATE TABLE a (x Array(DateTime64(3))) ENGINE = MergeTree ORDER BY tuple()",
		"CREATE TABLE a (x DateTime64) ENGINE = MergeTree ORDER BY x; CREATE VIEW v AS SELECT CAST(1 AS DateTime64(3))",
		"CREATE VIEW v AS SELECT CAST(1 AS DateTime64(3)) AS t",
	} {
		_, err := parseDateTime64Columns(map[string]string{"bad.sql": bad})
		require.Error(t, err, bad)
	}
}
