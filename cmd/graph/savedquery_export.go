package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/savedquery"
	"github.com/vulngraph/vulngraph/internal/cypher/corpus"
	"github.com/vulngraph/vulngraph/internal/db"
)

const savedQueryUsage = "usage: graph savedquery export --scrub [--out FILE]"

// savedQueryExportHeader heads an exported corpus file.
const savedQueryExportHeader = "// Saved queries exported by `graph savedquery export --scrub`: identifiers\n" +
	"// and email addresses in string literals are replaced with placeholders.\n"

// savedQueryLister is the part of savedquery.PGRepo the export reads.
type savedQueryLister interface {
	List(ctx context.Context) ([]savedquery.SavedQuery, error)
}

// savedQueryCmd handles `graph savedquery export --scrub`: it writes every
// stored saved query's Cypher in the differential harness's corpus format,
// scrubbed, for internal/cypher/testdata/corpus/saved/ (ADR 101). --scrub is
// required, so an export never carries a deployment's ids by accident.
func savedQueryCmd(ctx context.Context, args []string, getenv func(string) string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "export" {
		return fmt.Errorf("%s", savedQueryUsage)
	}
	fs := flag.NewFlagSet("savedquery export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	scrub := fs.Bool("scrub", false, "replace identifying literals (required)")
	out := fs.String("out", "", "write to FILE instead of stdout")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return fmt.Errorf("%s", savedQueryUsage)
	}
	if !*scrub {
		return fmt.Errorf("savedquery export: --scrub is required (%s)", savedQueryUsage)
	}
	pool, err := db.NewPool(ctx, pgDSN(getenv), 1)
	if err != nil {
		return fmt.Errorf("savedquery export: %w", err)
	}
	defer pool.Close()
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return fmt.Errorf("savedquery export: %w", err)
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	return exportSavedQueries(ctx, savedquery.NewPGRepo(pool), w)
}

// exportSavedQueries writes every saved query, ordered by id so an export of
// the same queries is the same file, under ids saved-1, saved-2, …: a
// query's name and description stay behind, as they can carry anything.
func exportSavedQueries(ctx context.Context, repo savedQueryLister, w io.Writer) error {
	qs, err := repo.List(ctx)
	if err != nil {
		return fmt.Errorf("exportSavedQueries: %w", err)
	}
	sort.Slice(qs, func(i, j int) bool { return qs[i].ID < qs[j].ID })
	s := corpus.NewScrubber()
	entries := make([]corpus.Entry, 0, len(qs))
	for i, q := range qs {
		scrubbed, err := s.Scrub(q.Cypher)
		if err != nil {
			return fmt.Errorf("exportSavedQueries: saved query %d: %w", i+1, err)
		}
		entries = append(entries, corpus.Entry{ID: fmt.Sprintf("saved-%d", i+1), Query: scrubbed})
	}
	if _, err := io.WriteString(w, corpus.Format(savedQueryExportHeader, entries)); err != nil {
		return fmt.Errorf("exportSavedQueries: %w", err)
	}
	return nil
}
