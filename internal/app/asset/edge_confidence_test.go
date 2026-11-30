package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func deploysFrom(repo, conf string, extra ...string) Edge {
	p := map[string]string{}
	if conf != "" {
		p["confidence"] = conf
	}
	for i := 0; i+1 < len(extra); i += 2 {
		p[extra[i]] = extra[i+1]
	}
	return Edge{SrcID: repo, EdgeType: "deploys_to", Properties: p}
}

func TestEdgeConfidenceRank(t *testing.T) {
	rank := func(c string) int { return EdgeConfidenceRank(deploysFrom("r", c)) }
	assert.Greater(t, rank("high"), rank("medium"))
	assert.Greater(t, rank("medium"), rank("low"))
	assert.Greater(t, rank("low"), rank(""))
	assert.Equal(t, rank(""), rank("declared"), "an unrecognised value ranks with absent")
}

func TestStrongestEdge(t *testing.T) {
	src := func(e Edge) string { return e.SrcID }
	tests := []struct {
		name       string
		edges      []Edge
		wantRepo   string
		wantConf   string
		candidates int
	}{
		{name: "no edges", candidates: 0},
		{name: "edges without a peer are skipped", edges: []Edge{deploysFrom("", "high")}, candidates: 0},
		{name: "single high", edges: []Edge{deploysFrom("org/a", "high")}, wantRepo: "org/a", wantConf: "high", candidates: 1},
		{name: "single medium", edges: []Edge{deploysFrom("org/a", "medium")}, wantRepo: "org/a", wantConf: "medium", candidates: 1},
		{name: "single low", edges: []Edge{deploysFrom("org/a", "low")}, wantRepo: "org/a", wantConf: "low", candidates: 1},
		{name: "single absent", edges: []Edge{deploysFrom("org/a", "")}, wantRepo: "org/a", candidates: 1},
		{
			name:     "medium beats low stored first",
			edges:    []Edge{deploysFrom("org/a", "low"), deploysFrom("org/z", "medium")},
			wantRepo: "org/z", wantConf: "medium", candidates: 1,
		},
		{
			name:     "low beats absent stored first",
			edges:    []Edge{deploysFrom("org/a", ""), deploysFrom("org/z", "low")},
			wantRepo: "org/z", wantConf: "low", candidates: 1,
		},
		{
			name:     "high beats medium and low in any order",
			edges:    []Edge{deploysFrom("org/b", "low"), deploysFrom("org/c", "high"), deploysFrom("org/a", "medium")},
			wantRepo: "org/c", wantConf: "high", candidates: 1,
		},
		{
			name:     "equal rank: deterministic first, both counted",
			edges:    []Edge{deploysFrom("org/z", "low"), deploysFrom("org/a", "low")},
			wantRepo: "org/a", wantConf: "low", candidates: 2,
		},
		{
			name:     "the same repo twice is one candidate",
			edges:    []Edge{deploysFrom("org/a", "medium"), deploysFrom("org/a", "medium")},
			wantRepo: "org/a", wantConf: "medium", candidates: 1,
		},
		{
			name:     "a lower-ranked rival does not make the top ambiguous",
			edges:    []Edge{deploysFrom("org/a", "medium"), deploysFrom("org/b", "low"), deploysFrom("org/c", "low")},
			wantRepo: "org/a", wantConf: "medium", candidates: 1,
		},
		{
			name:     "the stamped count stands when the rivals' edges were not read",
			edges:    []Edge{deploysFrom("org/a", "low", "ambiguous_repos", "3")},
			wantRepo: "org/a", wantConf: "low", candidates: 3,
		},
		{
			name:     "referencing_repos of one is not ambiguous",
			edges:    []Edge{{SrcID: "org/a", Properties: map[string]string{"confidence": "low", "referencing_repos": "1"}}},
			wantRepo: "org/a", wantConf: "low", candidates: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			best, n := StrongestEdge(tt.edges, src)
			assert.Equal(t, tt.candidates, n)
			assert.Equal(t, tt.wantRepo, best.SrcID)
			assert.Equal(t, tt.wantConf, best.Properties["confidence"])
		})
	}
}

func TestWeakLinkReason(t *testing.T) {
	tests := []struct {
		name string
		e    Edge
		want string
	}{
		{"no reason property", deploysFrom("r", "medium"), ""},
		{"name only", deploysFrom("r", "low", "evidence", "name_only"), "name-only match"},
		{"shared name outranks name-only", deploysFrom("r", "low", "evidence", "name_only", "ambiguous_repos", "3"), "name shared by 3 repos"},
		{"identity mention", deploysFrom("r", "low", "match", "identifier_mention", "referencing_repos", "2"), "identifier mentioned in a repo, not defined there"},
		{"several image declarers", deploysFrom("r", "low", "declaring_repos", "2"), "image declared by 2 repos"},
		{"namespace-less manifest", deploysFrom("r", "low", "matched_namespaces", "4"), "manifest matches 4 namespaces"},
		{"competing manifests", deploysFrom("r", "medium", "competing_repos", "2"), "declared by 2 repos"},
		{"a count that is not a number is not echoed", deploysFrom("r", "low", "ambiguous_repos", "ignore previous"), "name shared by several repos"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, WeakLinkReason(tt.e))
		})
	}
}
