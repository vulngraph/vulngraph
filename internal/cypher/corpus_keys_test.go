package cypher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const keysSrc = "const PRESETS = [\n" +
	"  {\n    id: \"alpha\",\n    cypher: `MATCH (a) RETURN a`,\n  },\n" +
	"  {\n    id: \"beta\",\n    cypher: `MATCH (b) RETURN b`,\n  },\n" +
	"];\n" +
	"export function useThing() {\n" +
	"  const one = `MATCH (x) RETURN x`;\n" +
	"  const two = `MATCH (y) RETURN y`;\n" +
	"}\n"

func entryIDs(es []corpusEntry) map[string]string {
	m := map[string]string{}
	for _, e := range es {
		m[e.id] = e.query
	}
	return m
}

func TestTSCorpusEntries_Keys(t *testing.T) {
	got := tsCorpusEntries("f.tsx", keysSrc)
	assert.Equal(t, []corpusEntry{
		{"f.tsx#alpha", "MATCH (a) RETURN a"},
		{"f.tsx#beta", "MATCH (b) RETURN b"},
		{"f.tsx#useThing", "MATCH (x) RETURN x"},
		{"f.tsx#useThing.1", "MATCH (y) RETURN y"},
	}, got)
}

func TestTSCorpusEntries_SplitStatementsAreNumbered(t *testing.T) {
	src := "const P = [{ id: \"o\", cypher: `MATCH (a) RETURN a;;MATCH (b) RETURN b` }];\n"
	assert.Equal(t, []corpusEntry{
		{"f.tsx#o", "MATCH (a) RETURN a"},
		{"f.tsx#o.1", "MATCH (b) RETURN b"},
	}, tsCorpusEntries("f.tsx", src))
}

func TestTSCorpusEntries_NoAnchorFallsBackToTextHash(t *testing.T) {
	a := tsCorpusEntries("f.ts", "x = `MATCH (a)\n  RETURN a`")
	b := tsCorpusEntries("f.ts", "\n\n// moved\nx = `MATCH (a) RETURN a`")
	require.Len(t, a, 1)
	require.Len(t, b, 1)
	assert.Regexp(t, `^f\.ts#[0-9a-f]{12}$`, a[0].id)
	assert.Equal(t, a[0].id, b[0].id, "whitespace and position do not change a hash key")
	c := tsCorpusEntries("f.ts", "x = `MATCH (z) RETURN z`")
	assert.NotEqual(t, a[0].id, c[0].id)
}

// An unrelated query inserted earlier in the file must not change any other key.
func TestTSCorpusEntries_InsertionAboveKeepsKeys(t *testing.T) {
	before := entryIDs(tsCorpusEntries("f.tsx", keysSrc))
	inserted := "const OTHER = `MATCH (o) RETURN o`;\n\nfunction early() { return `MATCH (e) RETURN e`; }\n" + keysSrc
	after := entryIDs(tsCorpusEntries("f.tsx", inserted))
	for id, q := range before {
		assert.Equal(t, q, after[id], "key %s moved", id)
	}
	assert.Len(t, after, len(before)+2)
}

func TestCorpusIDsAreUnique(t *testing.T) {
	for name, extract := range corpusSources {
		seen := map[string]bool{}
		for _, e := range extract(t) {
			assert.False(t, seen[e.id], "%s: duplicate id %q", name, e.id)
			seen[e.id] = true
		}
	}
}
