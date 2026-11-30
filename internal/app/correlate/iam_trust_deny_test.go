package correlate

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// roleWithTrustStatements builds an iam_role whose trust policy carries the given
// raw statements, so Deny statements can be expressed (roleWithTrust only emits a
// single Allow).
func roleWithTrustStatements(id string, statements ...map[string]any) asset.Asset {
	doc, _ := json.Marshal(map[string]any{"Statement": statements})
	pols, _ := json.Marshal([]map[string]string{{"type": "trust", "document": string(doc)}})
	return asset.Asset{ID: id, Type: "iam_role", Provider: asset.ProviderAWS,
		Metadata: map[string]string{"policies": string(pols)}}
}

// A principal an explicit Deny has revoked must not get a can_assume edge. This
// correlator carried its own Allow-only trust parser, so the revoked principal
// still produced an edge — and because blast-radius and enrichment BFS traverse
// can_assume, that phantom edge became a phantom attack path.
func TestIAMCanAssume_ExplicitDenyRemovesTheEdge(t *testing.T) {
	g := NewGraph([]asset.Asset{
		roleWithTrustStatements("arn:aws:iam::1:role/target",
			map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole",
				"Principal": map[string]any{"AWS": []any{
					"arn:aws:iam::1:role/allowed",
					"arn:aws:iam::1:role/revoked",
				}}},
			map[string]any{"Effect": "Deny", "Action": "sts:AssumeRole",
				"Principal": map[string]any{"AWS": "arn:aws:iam::1:role/revoked"}},
		),
	})

	edges := IAMCanAssume{}.Correlate(g)
	require.Len(t, edges, 1, "the revoked principal must not produce an edge")
	require.Equal(t, "arn:aws:iam::1:role/allowed", edges[0].SrcID)
}

// A Deny statement's own principals must never be read as if they were granted
// entry — the inverse error, where a Deny is mistaken for a grant.
func TestIAMCanAssume_DenyPrincipalIsNotAGrant(t *testing.T) {
	g := NewGraph([]asset.Asset{
		roleWithTrustStatements("arn:aws:iam::1:role/target",
			map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole",
				"Principal": map[string]any{"Service": "ec2.amazonaws.com"}},
			map[string]any{"Effect": "Deny", "Action": "sts:AssumeRole",
				"Principal": map[string]any{"AWS": "arn:aws:iam::1:role/attacker"}},
		),
	})

	require.Empty(t, IAMCanAssume{}.Correlate(g),
		"a service-only trust grants no principal entry, and the Deny names no grantee")
}

// An unconditional global Deny blocks assumption outright, so no edges survive.
func TestIAMCanAssume_GlobalDenyBlocksAllEdges(t *testing.T) {
	g := NewGraph([]asset.Asset{
		roleWithTrustStatements("arn:aws:iam::1:role/target",
			map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole",
				"Principal": map[string]any{"AWS": "arn:aws:iam::1:role/ci"}},
			map[string]any{"Effect": "Deny", "Action": "sts:AssumeRole", "Principal": "*"},
		),
	})

	require.Empty(t, IAMCanAssume{}.Correlate(g))
}

// "Deny NotPrincipal role/ci" pins the trust to role/ci; it does not revoke
// role/ci's own entry.
func TestIAMCanAssume_DenyNotPrincipalKeepsTheListedPrincipal(t *testing.T) {
	g := NewGraph([]asset.Asset{
		roleWithTrustStatements("arn:aws:iam::1:role/target",
			map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole",
				"Principal": map[string]any{"AWS": []any{
					"arn:aws:iam::1:role/ci",
					"arn:aws:iam::1:role/other",
				}}},
			map[string]any{"Effect": "Deny", "Action": "sts:AssumeRole",
				"NotPrincipal": map[string]any{"AWS": "arn:aws:iam::1:role/ci"}},
		),
	})

	edges := IAMCanAssume{}.Correlate(g)
	require.Len(t, edges, 1, "only the principal the Deny exempts keeps its edge")
	require.Equal(t, "arn:aws:iam::1:role/ci", edges[0].SrcID)
}

// "Allow *" pinned by "Deny NotPrincipal X" leaves X able to assume: X gets
// its edge, on the legacy path, on the staged path whatever the paging, and
// when a partial run touches only the role.
func TestIAMCanAssume_WildcardPinnedByDenyNotPrincipal(t *testing.T) {
	const pinned = "arn:aws:iam::1:role/pinned"
	rows := []asset.Asset{
		roleWithTrustStatements(pinned,
			map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"},
			map[string]any{"Effect": "Deny", "Action": "sts:AssumeRole",
				"NotPrincipal": map[string]any{"AWS": []any{"arn:aws:iam::1:role/ci", "arn:aws:iam::2:user/ops"}}}),
		roleWithTrustStatements("arn:aws:iam::1:role/public",
			map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole", "NotPrincipal": map[string]any{"AWS": "arn:aws:iam::1:role/ci"}}),
		{ID: "arn:aws:iam::1:role/ci", Type: "iam_role", AccountID: "1"},
		{ID: "arn:aws:iam::2:user/ops", Type: "iam_user", AccountID: "2"},
	}
	want := []asset.Edge{
		{SrcID: "arn:aws:iam::1:role/ci", SrcType: "iam_role", DstID: pinned, DstType: "iam_role", EdgeType: EdgeCanAssume,
			Properties: map[string]string{"origin": edgeOrigin, "rule": "can_assume"}},
		{SrcID: "arn:aws:iam::2:user/ops", SrcType: "iam_user", DstID: pinned, DstType: "iam_role", EdgeType: EdgeCanAssume,
			Properties: map[string]string{"origin": edgeOrigin, "rule": "can_assume"}},
	}
	rules := []Rule{IAMCanAssume{}}
	ctx := context.Background()

	legacy := &fakeWriter{}
	_, err := NewService(fakeLoader{assets: rows}, legacy, rules).Correlate(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, want, legacy.got)

	limits := DefaultStagedViewLimits()
	limits.PageRows = 1
	staged := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, rules).WithStagedViews(limits).Correlate(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, legacy.got, staged.got)

	partial := &fakeWriter{}
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, partial, rules).WithStagedViews(limits).
		PartialCorrelate(ctx, []string{pinned})
	require.NoError(t, err)
	require.ElementsMatch(t, want, partial.got)
}
