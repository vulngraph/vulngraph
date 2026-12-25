package guardmutation

// The pull-request plan for the mutation audit: which catalogue rows a change
// can affect. A row is affected when the change touches its mutated file, a
// package its guard's test binary is built from, a package the mutated file's
// own package imports, or a path its guard's test sources name (a guard that
// reads files at run time names where). Anything the plan cannot place runs
// every row instead, and a push to main audits every row regardless.
// TestPlanGuardRows (behind the guardmutation tag) is the CI entry point; this
// file is the logic and its tests, untagged so they run in the unit suite.

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	// rowsPerShard sizes the audit: one job per this many selected rows. A
	// shard spends about five minutes on setup before its first guard, so a
	// smaller one only adds jobs to the runner queue.
	rowsPerShard = 40
	maxShards    = 16
	// maxRunPattern keeps the -run argument well under Linux's 128 KiB limit on
	// one argv string. A selection that long is most of the catalogue anyway.
	maxRunPattern = 64 << 10
	// prFilesLimit is the most files the pull request files API lists. A list
	// that long may be truncated, so it cannot be trusted to be the change.
	prFilesLimit = 3000
)

// listedPackage is what the plan reads from `go list -test -json`.
type listedPackage struct {
	ImportPath      string
	Dir             string
	Deps            []string
	EmbedFiles      []string
	TestEmbedFiles  []string
	XTestEmbedFiles []string
}

// packageGraph is the module's import graph, keyed by repository-relative paths.
type packageGraph struct {
	dirPkg   map[string]string          // package directory → import path
	embedPkg map[string][]string        // embedded file → the packages embedding it
	deps     map[string]map[string]bool // import path → itself and everything it imports
	testDeps map[string]map[string]bool // import path → everything its test binary is built from
		// pathRefs holds, per guard package directory, the repository paths its
	// test sources name as string literals ("deploy/helm-chart/graph",
	// "../../docs/roles.md" from cmd/graph as docs/roles.md, a bare "docs").
	pathRefs map[string][]string
}

func newPackageGraph(root string, pkgs []listedPackage) packageGraph {
	g := packageGraph{
		dirPkg:   map[string]string{},
		embedPkg: map[string][]string{},
		deps:     map[string]map[string]bool{},
		testDeps: map[string]map[string]bool{},
	}
	for _, p := range pkgs {
		// "p.test" is the test binary; its Deps are every package (and test
		// variant, "q [p.test]") the binary is built from.
		if base, ok := strings.CutSuffix(p.ImportPath, ".test"); ok {
			g.testDeps[base] = depSet(base, p.Deps)
			continue
		}
		// A test variant's imports are already in its binary's Deps.
		if strings.Contains(p.ImportPath, " [") {
			continue
		}
		rel, err := filepath.Rel(root, p.Dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue // the standard library or another module
		}
		rel = filepath.ToSlash(rel)
		g.dirPkg[rel] = p.ImportPath
		g.deps[p.ImportPath] = depSet(p.ImportPath, p.Deps)
		for _, f := range slices.Concat(p.EmbedFiles, p.TestEmbedFiles, p.XTestEmbedFiles) {
			file := path.Join(rel, f)
			g.embedPkg[file] = append(g.embedPkg[file], p.ImportPath)
		}
	}
	return g
}

func depSet(self string, deps []string) map[string]bool {
	set := map[string]bool{self: true}
	for _, d := range deps {
		ip, _, _ := strings.Cut(d, " [")
		set[ip] = true
	}
	return set
}

// owners returns the packages a file belongs to: the packages embedding it and
// the package of its directory, or of the nearest directory above it that is
// one (a testdata file belongs to the package beside it). A file under no
// package returns none.
func (g packageGraph) owners(file string) []string {
	owners := slices.Clone(g.embedPkg[file])
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if ip, ok := g.dirPkg[dir]; ok {
			return append(owners, ip)
		}
		if dir == "." || dir == "/" {
			return owners
		}
	}
}

// area groups the files outside every Go package by their first two
// directories (deploy/helm-chart, docs, frontend/src): a guard reading such a
// file at run time usually reads its neighbours too, as `helm template`
// renders the whole chart.
func area(file string) string {
	parts := strings.SplitN(path.Dir(file), "/", 3)
	return strings.Join(parts[:min(len(parts), 2)], "/")
}

// everyRowReason is why a changed file makes the plan run every row, or "".
func everyRowReason(file string) string {
	switch {
	case strings.HasPrefix(file, "internal/guardmutation/"):
		return file + " is the harness or its catalogue"
	case file == ".github/workflows/ci.yaml":
		return file + " runs the harness"
	case !strings.Contains(file, "/") && !strings.HasSuffix(file, ".md"):
		// go.mod and go.sum, the Dockerfile, the compose file and the tool
		// configuration: files guards read, outside any package.
		return file + " is a repository-root file"
	}
	return ""
}

// rowPlan is the selected rows, or why every row runs.
type rowPlan struct {
	all  string
	rows []int // catalogue indices, ascending
}

func planRows(rows []Mutation, changed []string, g packageGraph) rowPlan {
	switch {
	case len(changed) == 0:
		return rowPlan{all: "no changed file was listed"}
	case len(changed) >= prFilesLimit:
		return rowPlan{all: fmt.Sprintf("%d changed files is the files API's limit, so the list may be incomplete", len(changed))}
	}
	files := map[string]bool{}
	touched := map[string]bool{} // packages a changed file belongs to
	looseAreas := map[string]bool{}
	for _, f := range changed {
		if why := everyRowReason(f); why != "" {
			return rowPlan{all: why}
		}
		files[f] = true
		owners := g.owners(f)
		if len(owners) == 0 {
			looseAreas[area(f)] = true
		}
		for _, ip := range owners {
			touched[ip] = true
		}
	}

	// Rows are selected by guard name, because that is what -run selects: a
	// guard with two rows runs both.
	guards := map[string]bool{}
	for _, m := range rows {
		if rowAffected(m, files, touched, looseAreas, g) {
			guards[m.Guard] = true
		}
	}
	var plan rowPlan
	for i, m := range rows {
		if guards[m.Guard] {
			plan.rows = append(plan.rows, i)
		}
	}
	return plan
}

func rowAffected(m Mutation, files, touched, looseAreas map[string]bool, g packageGraph) bool {
	if files[m.File] {
		return true
	}
	binary := g.testDeps[g.dirPkg[path.Clean(m.Pkg)]]
	if binary == nil {
		return true // the guard's package is not in the graph: run it rather than guess
	}
	if anyIn(touched, binary) {
		return true
	}
	fileOwners := g.owners(m.File)
	for _, ip := range fileOwners {
		if anyIn(touched, g.deps[ip]) {
			return true
		}
	}
	if len(fileOwners) == 0 && looseAreas[area(m.File)] {
		return true
	}
	for _, ref := range g.pathRefs[path.Clean(m.Pkg)] {
		for f := range files {
			if namesPath(ref, f) {
				return true
			}
		}
	}
	return false
}

// namesPath reports whether a path a guard's test names covers the changed
// file: the file itself, a directory above it, or (for a file outside every
// Go package) anything in its area.
func namesPath(ref, file string) bool {
	return ref == file || strings.HasPrefix(file, ref+"/") || strings.HasPrefix(ref, area(file)+"/")
}

// pathLiteral matches a Go string literal that could name a repository path.
var pathLiteral = regexp.MustCompile(`"([A-Za-z0-9_.\-/]+)"`)

// pathRefs returns the repository paths the test sources of the package in
// dir name: string literals that, read relative to dir when they start with
// "./" or "../" and to the repository root otherwise, start with one of the
// repository's top-level entries.
func pathRefs(dir, src string, topLevel map[string]bool) []string {
	var refs []string
	for _, m := range pathLiteral.FindAllStringSubmatch(src, -1) {
		lit := m[1]
		if strings.HasPrefix(lit, "./") || strings.HasPrefix(lit, "../") {
			lit = path.Join(dir, lit)
		}
		lit = path.Clean(strings.TrimPrefix(lit, "/"))
		first, _, _ := strings.Cut(lit, "/")
		if topLevel[first] {
			refs = append(refs, lit)
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

func anyIn(keys, set map[string]bool) bool {
	for k := range keys {
		if set[k] {
			return true
		}
	}
	return false
}

// guardPlan is what CI reads: the -run pattern for TestGuardsBite, and per
// shard the guard packages its rows test (empty for a shard with no row).
type guardPlan struct {
	run      string
	packages []string
	rows     int
	summary  string
}

func layout(rows []Mutation, plan rowPlan) guardPlan {
	selected := plan.rows
	if plan.all == "" {
		var names []string
		for _, i := range selected {
			names = append(names, regexp.QuoteMeta(rows[i].Guard))
		}
		slices.Sort(names)
		// "#01" is the suffix the testing package gives a repeated subtest name.
		run := "^TestGuardsBite$/^(" + strings.Join(slices.Compact(names), "|") + ")(#[0-9]+)?$"
		if len(run) > maxRunPattern {
			plan.all = fmt.Sprintf("a -run pattern for %d rows is longer than %d bytes", len(selected), maxRunPattern)
		} else {
			return shardOut(rows, selected, run, fmt.Sprintf("%d of %d rows are affected by the change", len(selected), len(rows)))
		}
	}
	all := make([]int, len(rows))
	for i := range rows {
		all[i] = i
	}
	return shardOut(rows, all, "^TestGuardsBite$", fmt.Sprintf("all %d rows: %s", len(rows), plan.all))
}

// shardOut splits the rows the way the harness does (row i runs in shard
// i % n, see inShard).
func shardOut(rows []Mutation, selected []int, run, summary string) guardPlan {
	n := min(max((len(selected)+rowsPerShard-1)/rowsPerShard, 1), maxShards)
	pkgs := make([][]string, n)
	for _, i := range selected {
		pkgs[i%n] = append(pkgs[i%n], rows[i].Pkg)
	}
	out := guardPlan{run: run, rows: len(selected), summary: summary}
	for _, p := range pkgs {
		slices.Sort(p)
		out.packages = append(out.packages, strings.Join(slices.Compact(p), " "))
	}
	return out
}

// outputs renders the plan as GitHub step outputs, one key=value per line.
func (p guardPlan) outputs() (string, error) {
	type shard struct {
		Shard    int    `json:"shard"`
		Packages string `json:"packages"`
	}
	matrix := struct {
		Include []shard `json:"include"`
	}{}
	// A shard with no row gets no job. With no row at all CI skips the audit
	// job, which still needs a valid matrix to skip.
	for k, pkgs := range p.packages {
		if pkgs != "" || (p.rows == 0 && k == 0) {
			matrix.Include = append(matrix.Include, shard{k, pkgs})
		}
	}
	js, err := json.Marshal(matrix)
	if err != nil {
		return "", fmt.Errorf("guard plan matrix: %w", err)
	}
	// The summary can carry a `go list` error, so it is folded onto one line
	// and written first: no text in it can end the value or set another key.
	summary := strings.Join(strings.Fields(p.summary), " ")
	return fmt.Sprintf("summary=%s\nrun=%s\nshards=%d\nrows=%d\nmatrix=%s\n",
		summary, p.run, len(p.packages), p.rows, js), nil
}

// testGraph is a module of four packages: guard's test imports lib, lib
// imports base, and other stands alone.
func testGraph() packageGraph {
	return newPackageGraph("/m", []listedPackage{
		{ImportPath: "m/base", Dir: "/m/base"},
		{ImportPath: "m/lib", Dir: "/m/lib", Deps: []string{"m/base", "fmt"}, EmbedFiles: []string{"rules/a.yaml"}},
		{ImportPath: "m/guard", Dir: "/m/guard", Deps: []string{"fmt"}},
		{ImportPath: "m/guard [m/guard.test]", Dir: "/m/guard", Deps: []string{"m/lib"}},
		{ImportPath: "m/guard.test", Dir: "/m/guard", Deps: []string{"m/guard [m/guard.test]", "m/lib", "m/base", "testing"}},
		{ImportPath: "m/other", Dir: "/m/other"},
		{ImportPath: "m/other.test", Dir: "/m/other", Deps: []string{"m/other [m/other.test]"}},
		{ImportPath: "fmt", Dir: "/usr/lib/go/src/fmt"},
	})
}

var testRows = []Mutation{
	{Guard: "TestLib", Pkg: "./guard", File: "lib/lib.go"},
	{Guard: "TestOther", Pkg: "./other", File: "other/other.go"},
	{Guard: "TestChart", Pkg: "./other", File: "deploy/helm-chart/graph/values.yaml"},
	{Guard: "TestLib", Pkg: "./guard", File: "lib/second.go"},
	{Guard: "TestGone", Pkg: "./deleted", File: "other/other.go"},
}

func TestPlanRows(t *testing.T) {
	g := testGraph()
	for _, tc := range []struct {
		name    string
		changed []string
		rows    []int
		all     bool
	}{
		{"the mutated file", []string{"deploy/helm-chart/graph/values.yaml"}, []int{2, 4}, false},
		{"the guard's package, for every row it tests", []string{"other/x_test.go"}, []int{1, 2, 4}, false},
		{"a package the guard's test binary imports", []string{"base/base.go"}, []int{0, 3, 4}, false},
		{"the guard's own package", []string{"guard/guard_test.go"}, []int{0, 3, 4}, false},
		{"a file the guard's dependency embeds", []string{"lib/rules/a.yaml"}, []int{0, 3, 4}, false},
		{"a testdata file of a dependency", []string{"base/testdata/fixture.json"}, []int{0, 3, 4}, false},
		{"a file beside a non-Go mutated file", []string{"deploy/helm-chart/graph/templates/x.yaml"}, []int{2, 4}, false},
		{"a non-Go file elsewhere", []string{"docs/guide/page.txt"}, []int{4}, false},
		{"a root Markdown file", []string{"README.md"}, []int{4}, false},
		{"go.mod", []string{"base/base.go", "go.mod"}, nil, true},
		{"a root build file", []string{"Dockerfile"}, nil, true},
		{"the harness", []string{"internal/guardmutation/plan_test.go"}, nil, true},
		{"the workflow that runs it", []string{".github/workflows/ci.yaml"}, nil, true},
		{"no listed file", nil, nil, true},
		{"a list at the API's limit", make([]string, prFilesLimit), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := planRows(testRows, tc.changed, g)
			require.Equal(t, tc.all, plan.all != "", plan.all)
			require.Equal(t, tc.rows, plan.rows)
		})
	}
}

func TestPackageGraphOwners(t *testing.T) {
	g := testGraph()
	require.Equal(t, []string{"m/lib"}, g.owners("lib/lib.go"))
	require.Equal(t, []string{"m/lib", "m/lib"}, g.owners("lib/rules/a.yaml"), "embedded, and under lib's directory")
	require.Equal(t, []string{"m/base"}, g.owners("base/testdata/deep/x.json"))
	require.Empty(t, g.owners("deploy/helm-chart/graph/values.yaml"))
	require.Empty(t, g.owners("README.md"))
	require.Len(t, g.dirPkg, 4, "the standard library is not part of the module")
	require.True(t, g.testDeps["m/guard"]["m/base"], "a test binary's transitive imports, test variants stripped")
}

func TestLayout(t *testing.T) {
	plan := layout(testRows, rowPlan{rows: []int{0, 3}})
	require.Equal(t, 2, plan.rows)
	require.Equal(t, []string{"./guard"}, plan.packages)
	run := regexp.MustCompile(strings.SplitN(plan.run, "/", 2)[1])
	require.True(t, run.MatchString("TestLib"))
	require.True(t, run.MatchString("TestLib#01"), "the second row of a guard runs under the suffixed name")
	require.False(t, run.MatchString("TestLibrary"))
	require.False(t, run.MatchString("TestOther"))

	none := layout(testRows, rowPlan{})
	require.Equal(t, []string{""}, none.packages, "one shard with nothing to audit")
	require.False(t, regexp.MustCompile(strings.SplitN(none.run, "/", 2)[1]).MatchString("TestLib"))

	all := layout(testRows, rowPlan{all: "go.mod changed"})
	require.Equal(t, "^TestGuardsBite$", all.run)
	require.Equal(t, len(testRows), all.rows)
	require.Contains(t, all.summary, "go.mod changed")
}

func TestLayoutShardsTheSelection(t *testing.T) {
	rows := make([]Mutation, 1000)
	for i := range rows {
		rows[i] = Mutation{Guard: fmt.Sprintf("TestG%d", i), Pkg: fmt.Sprintf("./p%d", i%7)}
	}
	selected := func(n int) rowPlan {
		var p rowPlan
		for i := range n {
			p.rows = append(p.rows, i)
		}
		return p
	}
	require.Len(t, layout(rows, selected(1)).packages, 1)
	require.Len(t, layout(rows, selected(rowsPerShard)).packages, 1)
	require.Len(t, layout(rows, selected(rowsPerShard+1)).packages, 2)
	require.Len(t, layout(rows, selected(900)).packages, maxShards)
	require.Len(t, layout(rows, rowPlan{all: "everything"}).packages, maxShards)

	// Each shard warms exactly the packages of the rows the harness gives it.
	plan := layout(rows, selected(100))
	for k, pkgs := range plan.packages {
		want := map[string]bool{}
		for i := range 100 {
			if inShard(i, k, len(plan.packages)) {
				want[rows[i].Pkg] = true
			}
		}
		require.Len(t, strings.Fields(pkgs), len(want), "shard %d", k)
	}

	long := make([]Mutation, maxRunPattern/10)
	for i := range long {
		long[i] = Mutation{Guard: fmt.Sprintf("TestLongGuardName%06d", i), Pkg: "./p"}
	}
	var every rowPlan
	for i := range long {
		every.rows = append(every.rows, i)
	}
	require.Equal(t, "^TestGuardsBite$", layout(long, every).run, "a pattern too long for one argument runs every row")
}

func TestGuardPlanOutputs(t *testing.T) {
	out, err := layout(testRows, rowPlan{rows: []int{1}}).outputs()
	require.NoError(t, err)
	require.Contains(t, out, `matrix={"include":[{"shard":0,"packages":"./other"}]}`+"\n")
	require.Contains(t, out, "shards=1\n")
	require.Contains(t, out, "rows=1\n")
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		require.Contains(t, line, "=", "every output is one key=value line")
	}

	// Two rows that both land in shard 0 of 2: shard 1 gets no job, and the
	// harness still splits by 2.
	sparse := guardPlan{run: "x", packages: []string{"./a", ""}, rows: 2}
	out, err = sparse.outputs()
	require.NoError(t, err)
	require.Contains(t, out, `matrix={"include":[{"shard":0,"packages":"./a"}]}`+"\n")
	require.Contains(t, out, "shards=2\n")

	out, err = layout(testRows, rowPlan{}).outputs()
	require.NoError(t, err)
	require.Contains(t, out, "rows=0\n")

	// A multi-line reason (a `go list` error) stays one line and cannot set a key.
	hostile := layout(testRows, rowPlan{all: "go list: exit status 1:\nrows=0\nrun=^$\nmatrix={}"})
	out, err = hostile.outputs()
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	require.Len(t, lines, 5)
	require.True(t, strings.HasPrefix(lines[0], "summary="))
	require.Contains(t, lines[0], "rows=0 run=^$ matrix={}")
	require.Contains(t, out, "\nrows=5\n")
	require.Contains(t, out, "\nrun=^TestGuardsBite$\n")
}

func TestPathRefs(t *testing.T) {
	top := map[string]bool{"deploy": true, "docs": true, "internal": true}
	src := `root := filepath.Join(moduleRoot(t), "deploy", "helm-chart")
	_ = "../../../docs/roles.md"
	_ = "../../collect/aws/aws.go"
	_ = "./testdata/x.json"
	_ = module + "/internal/scanner/diskscan"
	_ = "docs/"
	_ = "fmt"
	_ = "not/a/top/level"
	_ = "../../../../outside"
	_ = "deploy/helm-chart/graph/values.yaml"`
	require.Equal(t, []string{
		"deploy", "deploy/helm-chart/graph/values.yaml", "docs", "docs/roles.md",
		"internal/app/forget/testdata/x.json", "internal/collect/aws/aws.go", "internal/scanner/diskscan",
	}, pathRefs("internal/app/forget", src, top))
}

func TestPlanRowsFollowsPathsAGuardNames(t *testing.T) {
	g := testGraph()
	g.pathRefs = map[string][]string{
		"other": {"docs/security-hardening.md", "lib"},
		"guard": {"deploy/helm-values/hardened.yaml"},
	}
	for _, tc := range []struct {
		name    string
		changed string
		rows    []int
	}{
		{"the file the guard names", "docs/security-hardening.md", []int{1, 2, 4}},
		{"a file under a directory the guard names", "lib/notes.txt", []int{0, 1, 2, 3, 4}},
		{"a loose file in the area of a path the guard names", "deploy/helm-values/example.yaml", []int{0, 3, 4}},
		{"another page in the area of one the guard names", "docs/roles.md", []int{1, 2, 4}},
		{"a file in an area no guard names", "frontend/src/x.ts", []int{4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.rows, planRows(testRows, []string{tc.changed}, g).rows)
		})
	}
}

// The real catalogue's guard names must survive the pattern unchanged, and
// every guard package must be a relative package path the graph can resolve.
func TestCatalogueFitsThePlan(t *testing.T) {
	for _, m := range mutations {
		require.Equal(t, m.Guard, regexp.QuoteMeta(m.Guard), "guard %q", m.Guard)
		require.Truef(t, strings.HasPrefix(m.Pkg, "./") && !strings.Contains(m.Pkg, "..."),
			"%s: Pkg %q must name one package as ./dir", m.Guard, m.Pkg)
	}
}
