// Command graphschema-gen regenerates the files derived from the
// internal/graphschema registry. Run from the repo root:
//
//	go run ./cmd/graphschema-gen
//
// TestExportJSONIsFresh, TestExportExamplesJSONIsFresh and TestMarkdownDocIsCurrent
// (internal/graphschema) fail CI when a committed file is stale, and the frontend vitest pins preset
// Cypher rel labels to the loaded set in graph-schema.json.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

var outputs = []struct {
	path   string
	render func() ([]byte, error)
}{
	{"frontend/src/generated/graph-schema.json", graphschema.ExportJSON},
	{"frontend/src/generated/cypher-examples.json", graphschema.ExportExamplesJSON},
	{graphschema.MarkdownDocPath, func() ([]byte, error) { return []byte(graphschema.MarkdownDoc()), nil }},
}

func main() {
	for _, o := range outputs {
		if err := write(o.path, o.render); err != nil {
			fmt.Fprintf(os.Stderr, "graphschema-gen: %s: %v\n", o.path, err)
			os.Exit(1)
		}
		_, _ = fmt.Fprintln(os.Stdout, "wrote "+o.path) //nolint:forbidigo // one-shot codegen CLI, not service code
	}
}

func write(path string, render func() ([]byte, error)) error {
	b, err := render()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
