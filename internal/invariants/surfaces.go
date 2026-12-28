// Package invariants is the invariant suite's catalogue and checks (ADR 118):
// which read surfaces exist, how every number and list they return is
// classified (knownness.yaml), which pairs of surfaces must agree
// (parity.yaml), which caps must announce themselves (caps.yaml), and what is
// exempt or expected to fail (exempt.yaml). The static checks run in every
// `go test ./...`; the integration suite in cmd/graph drives the same
// catalogue against the production worker and serve.
package invariants

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/perfassurance"
)

// MCPTool is one MCP tool as its literal in internal/app/mcp declares it.
type MCPTool struct {
	Name        string
	Annotations string
	// Description is the literal text of the description, with every
	// non-literal part (a constant built at run time) left out.
	Description string
	// Args are the input schema's property names, when the schema is an
	// objSchema over a map literal.
	Args []string
	Pos  string
}

// Read reports whether the tool is in the suite's scope: it reads
// Vulngraph's own stores (annRead). annLiveRead tools call a cloud API and
// are out of scope.
func (t MCPTool) Read() bool { return t.Annotations == "annRead" }

var asGETRoute = regexp.MustCompile(`as GET (/api/[A-Za-z0-9_/{}.-]+)`)

// RESTRoutes are the REST GET routes the description says the tool mirrors
// ("as GET /api/queue").
func (t MCPTool) RESTRoutes() []string {
	var out []string
	for _, m := range asGETRoute.FindAllStringSubmatch(t.Description, -1) {
		route := strings.TrimRight(m[1], ".,;:)")
		if !slices.Contains(out, route) {
			out = append(out, route)
		}
	}
	return out
}

// Surfaces is the suite's denominator: every annRead MCP tool and every
// documented REST GET.
type Surfaces struct {
	Tools []MCPTool
	GETs  []string
}

// Discover lists the surfaces under the repository root and cross-checks
// them against perfassurance.Discover, so a tool or route that one discovery
// sees and the other does not fails instead of silently leaving the scope.
func Discover(root string) (Surfaces, error) {
	tools, err := mcpTools(filepath.Join(root, "internal/app/mcp"))
	if err != nil {
		return Surfaces{}, fmt.Errorf("Discover: %w", err)
	}
	spec, err := LoadSpec(root)
	if err != nil {
		return Surfaces{}, fmt.Errorf("Discover: %w", err)
	}
	entries, err := perfassurance.Discover(root)
	if err != nil {
		return Surfaces{}, fmt.Errorf("Discover: %w", err)
	}
	byName := map[string]MCPTool{}
	for _, t := range tools {
		byName[t.Name] = t
	}
	var s Surfaces
	for _, e := range entries {
		kind, name, _ := strings.Cut(e.ID, ":")
		switch kind {
		case "mcp":
			t, ok := byName[name]
			if !ok {
				return Surfaces{}, fmt.Errorf("Discover: MCP tool %s is registered but its literal was not read", name)
			}
			if t.Read() {
				s.Tools = append(s.Tools, t)
			}
		case "openapi":
			if spec.HasGET(name) {
				s.GETs = append(s.GETs, name)
			}
		}
	}
	if len(s.Tools) == 0 || len(s.GETs) == 0 {
		return Surfaces{}, fmt.Errorf("Discover: found %d read tools and %d GET routes", len(s.Tools), len(s.GETs))
	}
	slices.SortFunc(s.Tools, func(a, b MCPTool) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(s.GETs)
	return s, nil
}

// mcpTools reads every `tool{...}` literal in the MCP package.
func mcpTools(dir string) ([]MCPTool, error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("mcpTools: %w", err)
	}
	var files []*ast.File
	consts := map[string]string{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			return nil, fmt.Errorf("mcpTools: %w", err)
		}
		files = append(files, f)
		ast.Inspect(f, func(n ast.Node) bool {
			if v, ok := n.(*ast.ValueSpec); ok {
				for i, id := range v.Names {
					if i < len(v.Values) {
						if s, ok := stringLit(v.Values[i]); ok {
							consts[id.Name] = s
						}
					}
				}
			}
			return true
		})
	}
	var out []MCPTool
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "tool" {
				return true
			}
			t := MCPTool{Pos: fset.Position(lit.Pos()).String()}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, _ := kv.Key.(*ast.Ident)
				if key == nil {
					continue
				}
				switch key.Name {
				case "Name":
					if s, ok := stringLit(kv.Value); ok {
						t.Name = s
					} else if id, ok := kv.Value.(*ast.Ident); ok {
						t.Name = consts[id.Name]
					}
				case "Annotations":
					if id, ok := kv.Value.(*ast.Ident); ok {
						t.Annotations = id.Name
					}
				case "Description":
					t.Description = literalText(kv.Value, consts)
				case "InputSchema":
					t.Args = schemaArgs(kv.Value)
				}
			}
			if t.Name != "" {
				out = append(out, t)
			}
			return true
		})
	}
	return out, nil
}

func stringLit(e ast.Expr) (string, bool) {
	if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
		s, err := strconv.Unquote(b.Value)
		return s, err == nil
	}
	return "", false
}

// literalText concatenates the string literals (and package string
// constants) of a description expression, leaving out everything else.
func literalText(e ast.Expr, consts map[string]string) string {
	switch v := e.(type) {
	case *ast.BinaryExpr:
		return literalText(v.X, consts) + literalText(v.Y, consts)
	case *ast.ParenExpr:
		return literalText(v.X, consts)
	case *ast.Ident:
		return consts[v.Name]
	}
	s, _ := stringLit(e)
	return s
}

// schemaArgs reads the property names of objSchema(map[string]any{...}).
func schemaArgs(e ast.Expr) []string {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return nil
	}
	props, ok := call.Args[0].(*ast.CompositeLit)
	if !ok {
		return nil
	}
	var out []string
	for _, el := range props.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if s, ok := stringLit(kv.Key); ok {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}
