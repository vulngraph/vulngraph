package cypher

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	goparser "go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The corpus is every Cypher query the product ships, extracted from its
// sources. It is committed under testdata/corpus so the differential harness
// can run both engines over it without reaching into other packages, and
// TestCorpusIsFresh fails when a source changes without a regeneration:
//
//	go test ./internal/cypher -run TestCorpusIsFresh -update
//
// Sources are read as text or Go syntax rather than imported, because
// graphstore links the graph engine and explore keeps its queries private.

const repoRoot = "../.."

type corpusEntry struct {
	id, query string
}

// corpusSources maps each testdata/corpus file to its live extraction.
var corpusSources = map[string]func(t *testing.T) []corpusEntry{
	"named_queries.cypher": namedQueryCorpus,
	"examples.cypher":      exampleCorpus,
	"frontend.cypher":      frontendCorpus,
	"dspm.cypher":          dspmCorpus,
	"nl_prompt.cypher":     nlPromptCorpus,
}

// namedQueryCorpus reads every NamedQuery{Name: …, Query: …} literal in
// graphstore's non-test files, inventory entries included: their Query is
// not executed, but it is shown to people as Cypher.
func namedQueryCorpus(t *testing.T) []corpusEntry {
	var out []corpusEntry
	for _, f := range parseGoFiles(t, "internal/app/graphstore") {
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			fields := map[string]string{}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				if s, ok := stringLit(kv.Value); ok {
					fields[key.Name] = s
				}
			}
			if fields["Name"] != "" && fields["Query"] != "" {
				out = append(out, corpusEntry{fields["Name"], strings.TrimSpace(fields["Query"])})
			}
			return true
		})
	}
	return out
}

func exampleCorpus(*testing.T) []corpusEntry {
	var out []corpusEntry
	for _, ex := range graphschema.CypherExamples() {
		out = append(out, corpusEntry{ex.ID, strings.TrimSpace(ex.Cypher)})
	}
	return out
}

var (
	// tsTemplate is a TypeScript template literal, escape-aware (the
	// reserved-label form :\`Group\` carries escaped backticks). Same
	// extraction as graphstore's TestCypherLintCorpusIsClean.
	tsTemplate      = regexp.MustCompile("(?s)`(?:\\\\.|[^`\\\\])*`")
	tsInterpolation = regexp.MustCompile(`\$\{[^}]*\}`)
	// tsMatchString is a plain double-quoted string holding a query, such as
	// the Cypher editor's placeholder.
	tsMatchString = regexp.MustCompile(`"MATCH [^"\\\n]*"`)
)

// frontendCorpus reads every template literal containing MATCH, and every
// "MATCH …" string, in the frontend routes, components and lib, interpolations replaced with 0 and
// escapes decoded, as the browser sends them.
func frontendCorpus(t *testing.T) []corpusEntry {
	var files []string
	routes, err := filepath.Glob(filepath.Join(repoRoot, "frontend/src/routes/*.tsx"))
	require.NoError(t, err)
	for _, f := range routes {
		if !strings.HasSuffix(f, ".test.tsx") {
			files = append(files, f)
		}
	}
	err = filepath.WalkDir(filepath.Join(repoRoot, "frontend/src/components"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".tsx") && !strings.HasSuffix(p, ".test.tsx") {
			files = append(files, p)
		}
		return err
	})
	require.NoError(t, err)
	libs, err := filepath.Glob(filepath.Join(repoRoot, "frontend/src/lib/*.ts"))
	require.NoError(t, err)
	for _, f := range libs {
		if !strings.HasSuffix(f, ".test.ts") && !strings.HasSuffix(f, ".gen.ts") {
			files = append(files, f)
		}
	}
	var out []corpusEntry
	for _, f := range files {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		rel, _ := filepath.Rel(repoRoot, f)
		out = append(out, tsCorpusEntries(rel, string(src))...)
	}
	return out
}

// tsAnchor finds what a literal belongs to: an object's id: "x" or a top-level
// declaration. The nearest one before the literal names it.
var tsAnchor = regexp.MustCompile(`(?m)\bid:\s*"([^"\n]+)"|^(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|const|let|var)\s+(\w+)`)

// tsCorpusEntries extracts the queries of one TypeScript source, keyed
// "<rel>#<anchor>". The key changes only when the query's own anchor does:
// a position or ordinal over the whole file would renumber every later query
// whenever one is added above it. Several queries under one anchor are
// numbered .1, .2, … among themselves; a query with no anchor is keyed by a
// hash of its text.
func tsCorpusEntries(rel, src string) []corpusEntry {
	type literal struct {
		pos   int
		query string
	}
	var lits []literal
	for _, loc := range tsTemplate.FindAllStringIndex(src, -1) {
		lit := src[loc[0]:loc[1]]
		if !strings.Contains(lit, "MATCH ") {
			continue
		}
		q := tsInterpolation.ReplaceAllString(lit[1:len(lit)-1], "0")
		// Identity.tsx joins statements with ";;" and the client splits
		// them before sending each one.
		for _, part := range strings.Split(jsUnescape(q), ";;") {
			lits = append(lits, literal{loc[0], strings.TrimSpace(part)})
		}
	}
	for _, loc := range tsMatchString.FindAllStringIndex(src, -1) {
		lits = append(lits, literal{loc[0], src[loc[0]+1 : loc[1]-1]})
	}
	sort.SliceStable(lits, func(i, j int) bool { return lits[i].pos < lits[j].pos })

	anchors := tsAnchor.FindAllStringSubmatchIndex(src, -1)
	seen := map[string]int{}
	var out []corpusEntry
	for _, l := range lits {
		name := ""
		for _, m := range anchors {
			if m[0] >= l.pos {
				break
			}
			if m[2] >= 0 {
				name = src[m[2]:m[3]]
			} else {
				name = src[m[4]:m[5]]
			}
		}
		if name == "" {
			sum := sha256.Sum256([]byte(strings.Join(strings.Fields(l.query), " ")))
			name = hex.EncodeToString(sum[:])[:12]
		}
		id := rel + "#" + name
		if n := seen[id]; n > 0 {
			id = fmt.Sprintf("%s.%d", id, n)
		}
		seen[rel+"#"+name]++
		out = append(out, corpusEntry{id, l.query})
	}
	return out
}

// jsUnescape decodes the escapes a template literal's Cypher uses.
var jsUnescape = strings.NewReplacer(`\n`, "\n", `\t`, "\t", "\\`", "`", `\$`, "$", `\\`, `\`).Replace

// dspmCorpus evaluates explore/dspm.go's query constants and builds the
// worklist query for every lens, as dspmStoresQuery does.
func dspmCorpus(t *testing.T) []corpusEntry {
	f := parseGoFile(t, "internal/app/explore/dspm.go")
	ev := newConstEval(f)
	// dspmVaultPredicate is built by vaultPredicate() from correlate's list.
	types := correlate.SecretStoreTypes()
	quoted := make([]string, len(types))
	for i, ty := range types {
		quoted[i] = "'" + ty + "'"
	}
	ev.values["dspmVaultPredicate"] = "(a.type IN [" + strings.Join(quoted, ", ") + "])"

	var out []corpusEntry
	for _, name := range []string{"dspmAttrQuery", "dspmClassQuery", "dspmConfidenceQuery", "dspmTotalQuery"} {
		out = append(out, corpusEntry{name, ev.mustEval(t, name)})
	}
	template := sprintfTemplate(t, f, "dspmStoresQuery")
	lenses := ev.mapLiteral(t, "dspmLensWhere")
	keys := make([]string, 0, len(lenses))
	for k := range lenses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, lens := range keys {
		clause := ""
		if lenses[lens] != "" {
			clause = "\nWHERE " + lenses[lens]
		}
		out = append(out, corpusEntry{"dspmStoresQuery " + lens, fmt.Sprintf(template, clause, 500)})
	}
	return out
}

// nlPromptCorpus reads the A: answers of the NL→Cypher prompt's examples.
func nlPromptCorpus(t *testing.T) []corpusEntry {
	f := parseGoFile(t, "internal/reason/translate.go")
	prompt := newConstEval(f).mustEval(t, "cypherPromptExamples")
	var out []corpusEntry
	var q, question []string
	flush := func() {
		if len(q) > 0 {
			out = append(out, corpusEntry{strings.Join(question, " "), strings.TrimSpace(strings.Join(q, "\n"))})
		}
		q = nil
	}
	for _, line := range strings.Split(prompt, "\n") {
		switch {
		case strings.HasPrefix(line, "Q: "):
			flush()
			question = []string{strings.TrimPrefix(line, "Q: ")}
		case strings.HasPrefix(line, "A: "):
			q = []string{strings.TrimPrefix(line, "A: ")}
		case strings.TrimSpace(line) == "":
			flush()
		case q != nil:
			q = append(q, line)
		}
	}
	flush()
	return out
}

// --- Go source helpers ---

func parseGoFile(t *testing.T, rel string) *ast.File {
	t.Helper()
	f, err := goparser.ParseFile(gotoken.NewFileSet(), filepath.Join(repoRoot, rel), nil, 0)
	require.NoError(t, err)
	return f
}

func parseGoFiles(t *testing.T, dir string) []*ast.File {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(repoRoot, dir, "*.go"))
	require.NoError(t, err)
	sort.Strings(paths)
	var out []*ast.File
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		rel, _ := filepath.Rel(repoRoot, p)
		out = append(out, parseGoFile(t, rel))
	}
	return out
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != gotoken.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// constEval evaluates package-level string constants and variables built
// from literals, other such names, and +.
type constEval struct {
	decls  map[string]ast.Expr
	values map[string]string
}

func newConstEval(f *ast.File) *constEval {
	ev := &constEval{decls: map[string]ast.Expr{}, values: map[string]string{}}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					ev.decls[name.Name] = vs.Values[i]
				}
			}
		}
	}
	return ev
}

func (ev *constEval) eval(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		return stringLit(e)
	case *ast.Ident:
		if v, ok := ev.values[e.Name]; ok {
			return v, true
		}
		if d, ok := ev.decls[e.Name]; ok {
			return ev.eval(d)
		}
	case *ast.ParenExpr:
		return ev.eval(e.X)
	case *ast.BinaryExpr:
		if e.Op == gotoken.ADD {
			l, ok1 := ev.eval(e.X)
			r, ok2 := ev.eval(e.Y)
			return l + r, ok1 && ok2
		}
	}
	return "", false
}

func (ev *constEval) mustEval(t *testing.T, name string) string {
	t.Helper()
	d, ok := ev.decls[name]
	require.True(t, ok, "no declaration %s", name)
	s, ok := ev.eval(d)
	require.True(t, ok, "%s is not a constant string expression", name)
	return strings.TrimSpace(s)
}

// mapLiteral evaluates var name = map[K]string{key: value, …}; keys are
// identifiers (named constants) and are returned by name.
func (ev *constEval) mapLiteral(t *testing.T, name string) map[string]string {
	t.Helper()
	lit, ok := ev.decls[name].(*ast.CompositeLit)
	require.True(t, ok, "%s is not a composite literal", name)
	out := map[string]string{}
	for _, el := range lit.Elts {
		kv := el.(*ast.KeyValueExpr)
		v, ok := ev.eval(kv.Value)
		require.True(t, ok, "%s: value is not a constant string expression", name)
		out[kv.Key.(*ast.Ident).Name] = v
	}
	return out
}

// sprintfTemplate returns the format string of the fmt.Sprintf call in func name.
func sprintfTemplate(t *testing.T, f *ast.File, name string) string {
	t.Helper()
	var template string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" && len(call.Args) > 0 {
				template, _ = stringLit(call.Args[0])
			}
			return true
		})
	}
	require.NotEmpty(t, template, "no fmt.Sprintf template in %s", name)
	return template
}
