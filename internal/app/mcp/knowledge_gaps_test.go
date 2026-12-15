package mcp

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"

	"github.com/vulngraph/vulngraph/internal/app/note"
)

// gapSink collects what get_asset_context counts; accept false drops each.
type gapSink struct {
	got    []note.Gap
	accept bool
}

func (g *gapSink) Record(gap note.Gap) bool {
	g.got = append(g.got, gap)
	return g.accept
}

func (s *scenario) contextWithGaps(ctx context.Context, sink note.GapSink) string {
	s.t.Helper()
	h := s.handler().WithGaps(sink)
	resp := rpcCtx(s.t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"a-1"}}}`)
	require.Nil(s.t, resp.Error)
	return resultText(s.t, resp)
}

func TestGetAssetContext_CountsFixLocationGaps(t *testing.T) {
	want := note.Gap{SubjectKind: note.SubjectAsset, SubjectID: "a-1", Account: "111", Credential: "key:k-a"}
	agent := agentCtx("k-a", "u-a")

	t.Run("a fix location with no repo candidates is a gap", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		sink := &gapSink{accept: true}
		s.contextWithGaps(agent, sink)
		require.Equal(t, []note.Gap{want}, sink.got)
	})
	t.Run("a fix location that is not known is a gap", func(t *testing.T) {
		s := newScenario(t)
		s.graph.fixError = fmt.Errorf("ch down")
		sink := &gapSink{accept: true}
		s.contextWithGaps(agent, sink)
		require.Equal(t, []note.Gap{want}, sink.got)
	})
	t.Run("a fix location with a repo is not", func(t *testing.T) {
		s := newScenario(t)
		sink := &gapSink{accept: true}
		s.contextWithGaps(agent, sink)
		require.Empty(t, sink.got)
	})
	t.Run("a fresh declared deploys_from answers it", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		s.declare(note.RelationDeploysFrom, note.SubjectAccount, "111", `{"repo":"acme/infra"}`)
		s.recheck()
		sink := &gapSink{accept: true}
		text := s.contextWithGaps(agent, sink)
		require.Contains(t, text, `"deploys_from"`)
		require.Empty(t, sink.got)
	})
	t.Run("a declared deploys_from the evidence contradicts does not", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		s.declare(note.RelationDeploysFrom, note.SubjectAccount, "111", `{"repo":"acme/other"}`)
		s.recheck()
		sink := &gapSink{accept: true}
		s.contextWithGaps(agent, sink)
		require.Len(t, sink.got, 1)
	})
	t.Run("a visible answer is no gap even beside the caller's own lead on the asset", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		s.declare(note.RelationDeploysFrom, note.SubjectAccount, "111", `{"repo":"acme/infra"}`)
		s.mustPropose(agent, proposeDeploysFrom)
		s.recheck()
		sink := &gapSink{accept: true}
		text := s.contextWithGaps(agent, sink)
		require.Empty(t, sink.got)
		require.Contains(t, text, `"declared_repo":{"relation":"deploys_from"`)
		require.Contains(t, text, `"use":"answer"`)
	})
	t.Run("tokens of one identity are one credential", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		sink := &gapSink{accept: true}
		for _, tok := range []string{"t1", "t2"} {
			ctx := auth.ContextWithAPIKey(personCtx("u-a"), auth.APIKeyRecord{ID: tok, UserID: "u-a", AgentIdentityID: "id-1"})
			s.contextWithGaps(ctx, sink)
		}
		require.Equal(t, sink.got[0].Credential, sink.got[1].Credential)
		require.Equal(t, "identity:id-1", sink.got[0].Credential)
	})
	t.Run("the caller's own unaccepted proposal does not either", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		s.mustPropose(agent, proposeDeploysFrom)
		s.recheck()
		sink := &gapSink{accept: true}
		s.contextWithGaps(agent, sink)
		require.Len(t, sink.got, 1)
	})
	t.Run("declarations that could not be read are no evidence of a gap", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		sink := &gapSink{accept: true}
		h := NewHandler(s.graph, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{}).WithKnowledge(failingKnowledge{}).WithGaps(sink)
		resp := rpcCtx(t, agent, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"a-1"}}}`)
		require.Nil(t, resp.Error)
		require.Empty(t, sink.got)
	})
	t.Run("a person's session is no agent credential", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		sink := &gapSink{accept: true}
		s.contextWithGaps(viewerCtx(), sink)
		require.Empty(t, sink.got)
	})
	t.Run("a credential limited to some accounts gets no fix location and counts nothing", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		sink := &gapSink{accept: true}
		text := s.contextWithGaps(agentCtx("k-s", "u-s", "111"), sink)
		require.NotContains(t, text, "fix_location")
		require.Empty(t, sink.got)
	})
	t.Run("a dropped count changes nothing the caller reads", func(t *testing.T) {
		s := newScenario(t)
		s.graph.noRepos = true
		dropped := s.contextWithGaps(agent, &gapSink{accept: false})
		counted := s.contextWithGaps(agent, &gapSink{accept: true})
		require.Equal(t, counted, dropped)
		require.Equal(t, counted, s.contextWithGaps(agent, nil), "nor does having no sink")
	})
}
