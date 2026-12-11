package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

type fakeExpectationWriter struct {
	got   runtimeevent.NewExpectation
	calls int
	err   error
}

func (f *fakeExpectationWriter) Set(_ context.Context, in runtimeevent.NewExpectation) (runtimeevent.Expectation, error) {
	f.calls++
	f.got = in
	if f.err != nil {
		return runtimeevent.Expectation{}, f.err
	}
	return runtimeevent.Expectation{
		AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Reason: in.Reason, SetBy: in.SetBy,
		AuthorKind: runtimeevent.AuthorAgent, Status: runtimeevent.StatusProposed, ExpiresAt: in.ExpiresAt,
	}, nil
}

func expectedHandler(w ExpectationWriter) *Handler { return newHandler().WithRuntimeExpected(w) }

func markCall(args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mark_runtime_event_expected","arguments":` + args + `}}`
}

func markArgs(days string) string {
	return `{"asset_id":"lab/deployment/shop/checkout","source":"tetragon","rule":"process_kprobe","reason":"egress probe","expires_in_days":` + days + `}`
}

func TestMarkRuntimeEventExpected_StoresAProposedMark(t *testing.T) {
	w := &fakeExpectationWriter{}
	resp := rpcCtx(t, adminCtx(), expectedHandler(w), markCall(markArgs("14")))
	require.Nil(t, resp.Error)

	require.Equal(t, 1, w.calls)
	require.True(t, w.got.Agent, "an MCP mark is always an agent's, so it is stored proposed")
	require.Equal(t, "mcp:a@b.example", w.got.SetBy)
	require.Equal(t, "lab/deployment/shop/checkout", w.got.AssetID)
	require.Equal(t, "tetragon", w.got.Source)
	require.Equal(t, "process_kprobe", w.got.Rule)
	require.Equal(t, "egress probe", w.got.Reason)
	require.WithinDuration(t, time.Now().Add(14*24*time.Hour), w.got.ExpiresAt, time.Minute)

	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	require.Contains(t, text, `"status":"proposed"`)
	require.Contains(t, text, `"author_kind":"agent"`)
}

func TestMarkRuntimeEventExpected_ExpiryDaysAreOneToThirty(t *testing.T) {
	for _, tc := range []struct {
		days string
		ok   bool
	}{
		{`0`, false}, {`-1`, false}, {`31`, false}, {`365`, false}, {`"x"`, false}, {`1`, true}, {`30`, true},
	} {
		t.Run(tc.days, func(t *testing.T) {
			w := &fakeExpectationWriter{}
			resp := rpcCtx(t, adminCtx(), expectedHandler(w), markCall(markArgs(tc.days)))
			if tc.ok {
				require.Nil(t, resp.Error)
				require.Equal(t, 1, w.calls)
				return
			}
			require.NotNil(t, resp.Error)
			require.Equal(t, codeInvalidParams, resp.Error.Code)
			require.Zero(t, w.calls)
		})
	}
	w := &fakeExpectationWriter{}
	resp := rpcCtx(t, adminCtx(), expectedHandler(w), markCall(`{"asset_id":"a","source":"falco","rule":"r","reason":"x"}`))
	require.NotNil(t, resp.Error, "expires_in_days is required")
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Zero(t, w.calls)
}

func TestMarkRuntimeEventExpected_DomainValidationIsInvalidParams(t *testing.T) {
	for _, err := range expectedInputErrors {
		w := &fakeExpectationWriter{err: err}
		resp := rpcCtx(t, adminCtx(), expectedHandler(w), markCall(markArgs("7")))
		require.NotNil(t, resp.Error, err.Error())
		require.Equal(t, codeInvalidParams, resp.Error.Code, err.Error())
	}
	w := &fakeExpectationWriter{err: asset.ErrNotFound}
	resp := rpcCtx(t, adminCtx(), expectedHandler(w), markCall(markArgs("7")))
	require.NotNil(t, resp.Error)
	require.Contains(t, resp.Error.Message, "not found")
}

func TestMarkRuntimeEventExpected_PodWithOwnerNamesTheWorkload(t *testing.T) {
	w := &fakeExpectationWriter{err: fmt.Errorf("Set: %w", &runtimeevent.PodOwnerError{Owner: "lab/deployment/shop/checkout"})}
	resp := rpcCtx(t, adminCtx(), expectedHandler(w), markCall(markArgs("7")))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Contains(t, resp.Error.Message, "lab/deployment/shop/checkout")
	require.Contains(t, resp.Error.Message, "mark that workload instead")
}

func TestMarkRuntimeEventExpected_RealServiceRefusesBadSource(t *testing.T) {
	svc := runtimeevent.NewExpectService(nil, nil, nil, nil)
	resp := rpcCtx(t, adminCtx(), expectedHandler(svc), markCall(
		`{"asset_id":"a","source":"crowdstrike","rule":"r","reason":"x","expires_in_days":7}`))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
}

func TestMarkRuntimeEventExpected_RefusesNonAdminAndAnonymous(t *testing.T) {
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "anonymous": context.Background()} {
		t.Run(name, func(t *testing.T) {
			w := &fakeExpectationWriter{}
			resp := rpcCtx(t, ctx, expectedHandler(w), markCall(markArgs("7")))
			require.NotNil(t, resp.Error)
			require.Equal(t, codeForbidden, resp.Error.Code)
			require.Zero(t, w.calls, "the service must never be called")
		})
	}
}

func TestMarkRuntimeEventExpected_DescriptionSaysSuggestionOnly(t *testing.T) {
	b, err := json.Marshal(expectedHandler(&fakeExpectationWriter{}).tools["mark_runtime_event_expected"])
	require.NoError(t, err)
	desc := strings.ToLower(string(b))
	require.Contains(t, desc, "a suggestion a person must confirm")
	require.Contains(t, desc, "never hides events")
	require.Contains(t, desc, "never changes a score")
}
