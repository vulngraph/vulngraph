package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A node's score is the graph risk only when its label projected the score
// column and the label is not Package, whose score is a finding score: any
// other node's absent score is unknown, never a measured 0.
func TestGraphScoreKnown(t *testing.T) {
	require.True(t, graphScoreKnown(NodeAsset, map[string]any{"score": int64(0)}, "score"), "a projected 0 is a measurement")
	require.False(t, graphScoreKnown(NodeRepo, map[string]any{"m_id": "r"}, "m_score"), "Repo has no score column")
	require.False(t, graphScoreKnown(NodeAsset, map[string]any{"score": nil}, "score"), "a NULL score is no score")
	require.False(t, graphScoreKnown(NodePackage, map[string]any{"nscore": int64(40)}, "nscore"), "a package's score is its worst finding's")
}
