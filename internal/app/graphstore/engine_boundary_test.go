package graphstore

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// engineFiles are the only non-test files outside the engine packages that
// may import them: the GraphEngine adapter. Everything else in graphstore,
// and every other domain, reaches the graph through engine.go's interfaces
// and the Service, so the engine stays a replaceable projection (ADR 101).
var engineFiles = []string{
	"internal/app/graphstore/native_engine.go",
	"internal/app/graphstore/native_load.go",
}

var enginePackages = []string{
	"github.com/vulngraph/vulngraph/internal/graphmem",
	"github.com/vulngraph/vulngraph/internal/graphnative",
}

// TestOnlyTheAdapterImportsTheEngine keeps the engine seam across the repo:
// bfs, reach, blast adjacency, the load digest, fidelity, node rows, the
// named-query catalogue, the Service and every other domain stay
// engine-neutral.
func TestOnlyTheAdapterImportsTheEngine(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var importers []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch {
			case rel == "internal/graphmem", rel == "internal/graphnative", strings.HasPrefix(rel, "frontend"), strings.HasPrefix(rel, "."):
				if rel != "." {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			for _, pkg := range enginePackages {
				if p == pkg {
					importers = append(importers, filepath.ToSlash(rel))
				}
			}
		}
		return nil
	})
	require.NoError(t, err)
	sort.Strings(importers)
	importers = slices.Compact(importers)
	require.Equal(t, engineFiles, importers, "only the GraphEngine adapter may import the engine packages; "+
		"reach the graph through GraphEngine (engine.go) or the Service")
}
