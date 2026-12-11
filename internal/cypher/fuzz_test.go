package cypher

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

// FuzzParse checks that Parse never panics, that every error is an *Error
// pointing inside the query, and that every accepted query round-trips:
// the printed form parses to an equal AST and prints identically.
func FuzzParse(f *testing.F) {
	for _, q := range grammarCoverage {
		f.Add(q)
	}
	for _, b := range readOnlyBypasses {
		f.Add(b.query)
	}
	paths, err := filepath.Glob(filepath.Join(corpusDir, "*.cypher"))
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range paths {
		for _, e := range readCorpus(f, p) {
			f.Add(e.query)
		}
	}
	f.Fuzz(func(t *testing.T, q string) {
		first, err := Parse(q)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Parse returned %T, not *Error: %v", err, err)
			}
			if e.Code == "" || e.Message == "" || e.Pos.Line < 1 || e.Pos.Col < 1 || e.Pos.Offset > len(q) {
				t.Fatalf("malformed error %#v for %q", e, q)
			}
			return
		}
		printed := first.String()
		second, err := Parse(printed)
		if err != nil {
			t.Fatalf("printed form does not parse: %v\ninput:   %q\nprinted: %q", err, q, printed)
		}
		if again := second.String(); again != printed {
			t.Fatalf("printing is not a fixed point\ninput: %q\nfirst: %q\nthen:  %q", q, printed, again)
		}
		stripSpelling(reflect.ValueOf(first))
		stripSpelling(reflect.ValueOf(second))
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("round trip changed the AST\ninput:   %q\nprinted: %q", q, printed)
		}
	})
}
