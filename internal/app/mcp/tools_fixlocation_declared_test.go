package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/note"
)

// fixLocation returns the get_asset_context response's fix_location block, or nil when the key is absent.
func (s *scenario) fixLocation(ctx context.Context, h *Handler) map[string]any {
	s.t.Helper()
	if h == nil {
		h = s.handler()
	}
	resp := rpcCtx(s.t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"a-1"}}}`)
	require.Nil(s.t, resp.Error)
	text := resultText(s.t, resp)
	var out map[string]any
	require.NoError(s.t, json.Unmarshal([]byte(text[strings.Index(text, "{"):strings.LastIndex(text, "}")+1]), &out))
	fl, _ := out["fix_location"].(map[string]any)
	return fl
}

func TestFixLocationDeclared(t *testing.T) {
	t.Run("declared team and repo sit beside the evidence with their own use", func(t *testing.T) {
		s := newScenario(t)
		s.declare(note.RelationAccountableTeam, note.SubjectAsset, "a-1", `{"team":"data-platform"}`)
		s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", `{"repo":"acme/infra","path":"stacks/db"}`)
		s.recheck()
		fl := s.fixLocation(viewerCtx(), nil)

		team := fl["declared_team"].(map[string]any)
		require.Equal(t, map[string]any{"team": "data-platform"}, team["value"])
		require.Equal(t, "verify_first", team["use"], "the recheck found the routed owner is payments, not the declared team")
		require.Equal(t, "contradicted", team["check"].(map[string]any)["state"])
		require.Equal(t, "admin@b.example", team["declared_by"])
		repo := fl["declared_repo"].(map[string]any)
		require.Equal(t, "answer", repo["use"])
		require.Equal(t, map[string]any{"repo": "acme/infra", "path": "stacks/db"}, repo["value"])

		require.Equal(t, "payments", fl["winner"].(map[string]any)["team"], "a declaration never changes the routed owner")
		require.Equal(t, "acme/infra", fl["repos"].([]any)[0].(map[string]any)["repo"])
		require.NotContains(t, fl, "declared_known")
	})

	t.Run("nothing declared leaves the block as it was", func(t *testing.T) {
		s := newScenario(t)
		fl := s.fixLocation(viewerCtx(), nil)
		require.NotContains(t, fl, "declared_team")
		require.NotContains(t, fl, "declared_repo")
		require.NotContains(t, fl, "declared_known")
	})

	t.Run("the asset's own claim wins over its account's", func(t *testing.T) {
		s := newScenario(t)
		s.declare(note.RelationAccountableTeam, note.SubjectAccount, "111", `{"team":"account-team"}`)
		s.recheck()
		fl := s.fixLocation(viewerCtx(), nil)
		require.Equal(t, map[string]any{"team": "account-team"}, fl["declared_team"].(map[string]any)["value"])
		s.declare(note.RelationAccountableTeam, note.SubjectAsset, "a-1", `{"team":"payments"}`)
		s.recheck()
		fl = s.fixLocation(viewerCtx(), nil)
		team := fl["declared_team"].(map[string]any)
		require.Equal(t, map[string]any{"team": "payments"}, team["value"])
		require.Equal(t, "answer", team["use"])
		require.Equal(t, "asset", team["subject"].(map[string]any)["kind"])
	})

	t.Run("a claim that cannot be relied on at all is left out", func(t *testing.T) {
		s := newScenario(t)
		s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
		s.graph.fixError = fmt.Errorf("ch down")
		s.recheck() // the claim's check is unknown: withheld
		fl := s.fixLocation(viewerCtx(), nil)
		require.NotContains(t, fl, "declared_repo")
		require.Equal(t, false, fl["known"], "the evidence is unmeasured, and the declaration is not offered in its place")
	})

	t.Run("an unreadable declaration store is declared_known false and the evidence still returns", func(t *testing.T) {
		s := newScenario(t)
		h := NewHandler(s.graph, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{}).WithKnowledge(failingKnowledge{})
		fl := s.fixLocation(viewerCtx(), h)
		require.Equal(t, false, fl["declared_known"])
		require.NotContains(t, fl, "declared_team")
		require.Equal(t, true, fl["known"])

		h = NewHandler(s.graph, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{})
		fl = s.fixLocation(viewerCtx(), h)
		require.Equal(t, false, fl["declared_known"], "no source configured is not 'nothing declared'")
	})

	t.Run("an account-limited caller still gets no fix_location key", func(t *testing.T) {
		s := newScenario(t)
		s.declare(note.RelationAccountableTeam, note.SubjectAsset, "a-1", `{"team":"payments"}`, "111")
		require.Nil(t, s.fixLocation(scopedTo("111"), nil))
	})

	t.Run("ownership routing does not read declarations", func(t *testing.T) {
		s := newScenario(t)
		before := s.fixLocation(viewerCtx(), nil)["winner"]
		s.declare(note.RelationAccountableTeam, note.SubjectAsset, "a-1", `{"team":"someone-else"}`)
		require.Equal(t, before, s.fixLocation(viewerCtx(), nil)["winner"])
	})
}
