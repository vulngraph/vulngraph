// Package corpus reads and writes the query corpus of ADR 101's differential
// harness (internal/cypher/testdata/corpus), and scrubs exported saved
// queries before they join it.
//
// A corpus file is Cypher text: each query follows a line
// "// vulngraph-corpus: <id>", and anything before the first such line is a
// header.
package corpus

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Marker starts the line that names the query after it.
const Marker = "// vulngraph-corpus: "

// Entry is one corpus query.
type Entry struct {
	ID    string
	Query string
}

// Format renders entries under header, which should end with a newline.
func Format(header string, entries []Entry) string {
	var b strings.Builder
	b.WriteString(header)
	for _, e := range entries {
		b.WriteString("\n" + Marker + e.ID + "\n" + strings.TrimSpace(e.Query) + "\n")
	}
	return b.String()
}

// Parse reads the entries of a corpus file's text.
func Parse(src string) []Entry {
	var out []Entry
	for _, chunk := range strings.Split(src, "\n"+Marker)[1:] {
		id, q, _ := strings.Cut(chunk, "\n")
		out = append(out, Entry{ID: id, Query: strings.TrimSpace(q)})
	}
	return out
}

// ReadFiles reads every entry of the files matching each glob pattern, with
// each id prefixed by its file's base name. A pattern that matches nothing
// adds nothing.
func ReadFiles(patterns ...string) ([]Entry, error) {
	var out []Entry
	for _, pat := range patterns {
		paths, err := filepath.Glob(pat)
		if err != nil {
			return nil, fmt.Errorf("corpus.ReadFiles: %w", err)
		}
		for _, p := range paths {
			src, err := os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("corpus.ReadFiles: %w", err)
			}
			for _, e := range Parse(string(src)) {
				out = append(out, Entry{ID: filepath.Base(p) + " " + e.ID, Query: e.Query})
			}
		}
	}
	return out, nil
}
