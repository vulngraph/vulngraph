package finding

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// findingsReads matches a read of the findings table in query text: after
// FROM or JOIN, bare, quoted or database-qualified. commaJoin matches one in a
// comma join (`assets a, findings f`); it is applied only to text that is SQL
// (holds SELECT and FROM), since prose has commas before "findings" too.
var (
	findingsReads = regexp.MustCompile("(?i)\\b(?:FROM|JOIN)\\s+(?:[`\"]?\\w+[`\"]?\\.)?[`\"]?findings[`\"]?(?:[^\\w.`\"]|$)")
	commaJoin     = regexp.MustCompile("(?i),\\s*(?:[`\"]?\\w+[`\"]?\\.)?[`\"]?findings[`\"]?\\s+\\w")
)

// readsFindings reports whether query text q reads the findings table, or a
// table named at run time.
func readsFindings(q string) bool {
	return findingsReads.MatchString(q) || openTable.MatchString(q) || sqlCommaJoin(q)
}

func sqlCommaJoin(q string) bool {
	return strings.Contains(q, "SELECT") && strings.Contains(q, "FROM") && commaJoin.MatchString(q)
}

// openTable matches a FROM or JOIN whose table is not in the literal: a name
// concatenated in at run time. Whether it is findings cannot be told, so it
// needs the condition or an exemption like any findings read.
var openTable = regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s*` + holeMarker)

// Markers the reconstructed query text carries in place of code.
const (
	condMarker = "\x00COND\x00"
	holeMarker = "\x00HOLE\x00"
)

// findingsReaderDecls returns, per top-level declaration whose code holds a
// query that reads findings (or a table named at run time), whether every such
// query applies NotAlertOnlyCond where it counts. A query is one string
// expression: a literal, or a + chain of literals and identifiers, rebuilt as
// text with markers for the condition and for any other code. Each read must
// have the condition in its own scope or an enclosing one (scopes are
// parentheses): a condition only in a sibling subquery (an inner IN) does not
// filter the outer read, and a reference outside the query (a stray
// `_ = NotAlertOnlyCond`, a comment) does not count. A const or var is keyed by
// its name, a function by its name (receiver-qualified for methods).
func findingsReaderDecls(path string, src []byte) (map[string]bool, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	judge := func(name string, n ast.Node) {
		reads, ok := false, true
		for _, q := range queryTexts(n) {
			if !readsFindings(q) {
				continue
			}
			reads = true
			ok = ok && condCoversReads(q)
		}
		if reads {
			out[name] = ok
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, n := range vs.Names {
						judge(n.Name, vs)
					}
				}
			}
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) == 1 {
				name = strings.TrimPrefix(exprName(d.Recv.List[0].Type), "*") + "." + name
			}
			judge(name, d)
		}
	}
	return out, nil
}

func exprName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.StarExpr:
		return "*" + exprName(v.X)
	case *ast.Ident:
		return v.Name
	case *ast.IndexExpr:
		return exprName(v.X)
	}
	return ""
}

// queryTexts rebuilds every maximal string expression under n. The code a +
// chain holds as a hole (a fmt.Sprintf call, say) is searched for queries of
// its own.
func queryTexts(n ast.Node) []string {
	var out []string
	ast.Inspect(n, func(c ast.Node) bool {
		switch e := c.(type) {
		case *ast.BinaryExpr:
			if e.Op == token.ADD && hasString(e) {
				var holes []ast.Expr
				out = append(out, rebuild(e, &holes))
				for _, h := range holes {
					out = append(out, queryTexts(h)...)
				}
				return false
			}
		case *ast.BasicLit:
			if e.Kind == token.STRING {
				out = append(out, rebuild(e, nil))
			}
		}
		return true
	})
	return out
}

func hasString(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(c ast.Node) bool {
		if lit, ok := c.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			found = true
		}
		return !found
	})
	return found
}

// rebuild is e as query text; the code it stands a hole in for goes to holes.
func rebuild(e ast.Expr, holes *[]ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			if s, err := strconv.Unquote(v.Value); err == nil {
				return s
			}
		}
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			return rebuild(v.X, holes) + rebuild(v.Y, holes)
		}
	case *ast.ParenExpr:
		return rebuild(v.X, holes)
	case *ast.Ident:
		if v.Name == "NotAlertOnlyCond" {
			return condMarker
		}
	case *ast.SelectorExpr:
		if v.Sel.Name == "NotAlertOnlyCond" {
			return condMarker
		}
	}
	if holes != nil {
		*holes = append(*holes, e)
	}
	return holeMarker
}

// condCoversReads reports whether every findings read (and run-time table) in
// q has a condition marker in its own parenthesis scope or an enclosing one.
func condCoversReads(q string) bool {
	scopeAt := make([]int, len(q)+1) // innermost open paren index at each byte; -1 is the top
	parent := map[int]int{-1: -2}
	stack := []int{-1}
	for i := 0; i < len(q); i++ {
		scopeAt[i] = stack[len(stack)-1]
		switch q[i] {
		case '(':
			parent[i] = stack[len(stack)-1]
			stack = append(stack, i)
		case ')':
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	scopeAt[len(q)] = stack[len(stack)-1]
	condScopes := map[int]bool{}
	for i := 0; ; {
		j := strings.Index(q[i:], condMarker)
		if j < 0 {
			break
		}
		condScopes[scopeAt[i+j]] = true
		i += j + len(condMarker)
	}
	covered := func(at int) bool {
		for s := scopeAt[at]; s != -2; s = parent[s] {
			if condScopes[s] {
				return true
			}
		}
		return false
	}
	res := []*regexp.Regexp{findingsReads, openTable}
	if sqlCommaJoin(q) {
		res = append(res, commaJoin)
	}
	for _, re := range res {
		for _, m := range re.FindAllStringIndex(q, -1) {
			if !covered(m[0]) {
				return false
			}
		}
	}
	return true
}

// Probes: each query shape the scan must flag, and the shapes it must pass.
func TestAlertOnlyScanProbes(t *testing.T) {
	for name, tc := range map[string]struct {
		src     string
		applies bool
	}{
		"bare read":               {"const q = `SELECT id FROM findings GROUP BY id`", false},
		"quoted table":            {"const q = \"SELECT id FROM `findings` WHERE x\"", false},
		"db-qualified":            {"const q = `SELECT id FROM vulngraph.findings`", false},
		"join":                    {"const q = `SELECT a.id FROM assets a JOIN findings f ON f.resource_id = a.id`", false},
		"comma join":              {"const q = `SELECT a.id FROM assets a, findings f WHERE f.resource_id = a.id`", false},
		"concatenated table":      {"const q = `SELECT id FROM ` + table + ` WHERE x`", false},
		"cond in inner IN only":   {"const q = `SELECT id FROM findings WHERE id IN (SELECT id FROM findings WHERE ` + NotAlertOnlyCond + `)`", false},
		"cond in a comment":       {"// NotAlertOnlyCond\nconst q = `SELECT id FROM findings`", false},
		"stray reference":         {"func f() string { _ = NotAlertOnlyCond; return `SELECT id FROM findings` }", false},
		"cond in the same scope":  {"const q = `SELECT id FROM findings WHERE ` + NotAlertOnlyCond", true},
		"cond outside a subquery": {"const q = `SELECT id FROM (SELECT id, source FROM findings) WHERE ` + finding.NotAlertOnlyCond", true},
		"both reads covered":      {"const q = `SELECT id FROM findings WHERE ` + NotAlertOnlyCond + ` AND id IN (SELECT id FROM findings WHERE x)`", true},
		"no findings read":        {"const q = `SELECT id FROM assets`", true},
	} {
		t.Run(name, func(t *testing.T) {
			decls, err := findingsReaderDecls("probe.go", []byte("package p\n"+tc.src+"\n"))
			require.NoError(t, err)
			if name == "no findings read" {
				require.Empty(t, decls)
				return
			}
			require.Len(t, decls, 1)
			for _, applies := range decls {
				require.Equal(t, tc.applies, applies)
			}
		})
	}
}
