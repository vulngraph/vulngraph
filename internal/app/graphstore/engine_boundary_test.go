package graphstore

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const ladybugImportPath = "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"

// ladybugFiles are the only non-test files that may import the Ladybug binding:
// the Ladybug GraphEngine. Everything else in graphstore reaches the engine
// through engine.go's interfaces, so a second engine can replace this one
// without touching the load, refresh, query or blast logic.
var ladybugFiles = []string{
	"ladybug_copy.go",
	"ladybug_engine.go",
	"ladybug_pool.go",
	"ladybug_unwind.go",
}

// TestEngineAgnosticFilesDoNotImportLadybug keeps the engine seam: bfs, reach,
// blast adjacency, the load digest, fidelity, the asset filter, node rows, the
// data signals, metadata keys, the named-query catalogue, the digest gate and
// the Service itself must stay engine-neutral.
func TestEngineAgnosticFilesDoNotImportLadybug(t *testing.T) {
	names, err := filepath.Glob("*.go")
	require.NoError(t, err)
	allowed := map[string]bool{}
	for _, f := range ladybugFiles {
		allowed[f] = true
	}
	var importers []string
	agnostic := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		require.NoError(t, err, name)
		imports := false
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			require.NoError(t, err)
			imports = imports || path == ladybugImportPath
		}
		if imports {
			importers = append(importers, name)
		}
		if !allowed[name] {
			agnostic++
			require.Falsef(t, imports, "%s imports the Ladybug binding. Only %v may: move the engine-specific "+
				"code there and reach it through GraphEngine (engine.go).", name, ladybugFiles)
		}
	}
	sort.Strings(importers)
	require.Equal(t, ladybugFiles, importers, "every listed Ladybug file must still be one")
	require.Positive(t, agnostic)
}
