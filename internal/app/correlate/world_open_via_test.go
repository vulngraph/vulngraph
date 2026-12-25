package correlate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// worldOpenVia is the shape of a via an exposure rule writes for a firewall
// rule open to every address: on the asset's own address, or on a load
// balancer listener the rule admits.
var worldOpenVia = regexp.MustCompile(`^[a-z]+_(sg|nsg|firewall|lb_listener)_(world_)?open$`)

// The NL translator and graph_query's warnings tell a world-open exposure by
// its via (graphschema.WorldOpenExposureVias); a producer writing a value the
// list lacks would make every such exposure read as some other kind.
func TestWorldOpenViasMatchSchema(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	found := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && worldOpenVia.MatchString(s) {
					found[s] = true
				}
			}
			return true
		})
	}
	want := map[string]bool{}
	for _, v := range graphschema.WorldOpenExposureVias {
		want[v] = true
	}
	require.Equal(t, want, found)
}
