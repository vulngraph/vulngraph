package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type staticDriftWindow struct{ w asset.DriftWindow }

func (s staticDriftWindow) Window(context.Context, time.Duration) (asset.DriftWindow, error) {
	return s.w, nil
}

type memMuteStore struct {
	mutes []asset.DriftMute
	calls int
}

func (m *memMuteStore) ListDriftMutes(context.Context) ([]asset.DriftMute, error) {
	return m.mutes, nil
}

func (m *memMuteStore) CreateDriftMute(_ context.Context, x asset.DriftMute, _ int) (asset.DriftMute, error) {
	m.calls++
	x.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", len(m.mutes)+1)
	m.mutes = append(m.mutes, x)
	return x, nil
}

func (m *memMuteStore) DeleteDriftMute(_ context.Context, id string) error {
	m.calls++
	for i, x := range m.mutes {
		if x.ID == id {
			m.mutes = append(m.mutes[:i], m.mutes[i+1:]...)
			return nil
		}
	}
	return asset.ErrDriftMuteNotFound
}

func driftViewWindow() asset.DriftWindow {
	at := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	var es []asset.DriftEvent
	for i := range 12 {
		acct := "111111111111"
		if i%3 == 0 {
			acct = "222222222222"
		}
		es = append(es, asset.DriftEvent{
			Kind: asset.DriftKindNewAsset, AssetID: fmt.Sprintf("vol-%04d", i), AssetName: fmt.Sprintf("vol-0%016x", i+1),
			AssetType: "ebs_volume", Provider: "aws", AccountID: acct, Region: "us-east-2",
			DetectedAt: at.Add(-time.Duration(i) * time.Minute), FindingsKnown: true, ScoreKnown: true,
		})
	}
	return asset.DriftWindow{Events: es, Complete: true}
}

func driftViewSetup() (*Handler, *asset.DriftViewService, *memMuteStore) {
	store := &memMuteStore{}
	svc := asset.NewDriftViewService(staticDriftWindow{driftViewWindow()}, store)
	return newHandler().WithDriftView(svc), svc, store
}

// summarize_drift answers with the numbers GET /api/drift/view gives.
func TestSummarizeDrift_SameNumbersAsTheDriftPage(t *testing.T) {
	h, svc, _ := driftViewSetup()
	got := fencedBody(t, callTool(t, viewerCtx(), h, toolSummarizeDrift, map[string]any{"type": "ebs_volume", "limit": 10}))

	rec := httptest.NewRecorder()
	asset.NewDriftHandler(nil, svc).View(rec, httptest.NewRequest(http.MethodGet, "/api/drift/view?type=ebs_volume&limit=10", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var rest map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rest))
	require.Equal(t, rest, got)
	require.EqualValues(t, 12, got["total"])
	require.Equal(t, true, got["complete"])
	require.Len(t, got["groups"], 2, "one vol-* row per account")
}

func TestSummarizeDrift_CountsOnlyTheCredentialsAccounts(t *testing.T) {
	h, _, _ := driftViewSetup()
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"222222222222"}})
	got := fencedBody(t, callTool(t, ctx, h, toolSummarizeDrift, nil))
	require.EqualValues(t, 4, got["total"])
	require.EqualValues(t, 4, got["scanned"])
	accounts := got["facets"].(map[string]any)["accounts"].([]any)
	require.Len(t, accounts, 1, "no other account is named, even in a facet")
}

// withAccountless adds GitHub changes, which carry no account, to the window.
func withAccountless(w asset.DriftWindow) asset.DriftWindow {
	at := time.Date(2026, 12, 27, 9, 30, 0, 0, time.UTC)
	for i := range 3 {
		w.Events = append(w.Events, asset.DriftEvent{
			Kind: asset.DriftKindNewAsset, AssetID: fmt.Sprintf("pkg-%d", i), AssetName: fmt.Sprintf("pkg:npm/example-%d@1.0.0", i),
			AssetType: "package", Provider: "github", DetectedAt: at, FindingsKnown: true, ScoreKnown: true,
		})
	}
	return w
}

// An unlimited caller sees accountless (GitHub) changes exactly as the Drift
// page does; only an account-limited credential has them withheld.
func TestSummarizeDrift_UnlimitedCallerSeesAccountlessChanges(t *testing.T) {
	svc := asset.NewDriftViewService(staticDriftWindow{withAccountless(driftViewWindow())}, &memMuteStore{})
	h := newHandler().WithDriftView(svc)
	for _, query := range []string{"", "provider=github", "type=package", "account=(none)"} {
		args := map[string]any{}
		if query != "" {
			k, v, _ := strings.Cut(query, "=")
			args[k] = v
		}
		got := fencedBody(t, callTool(t, viewerCtx(), h, toolSummarizeDrift, args))
		rec := httptest.NewRecorder()
		asset.NewDriftHandler(nil, svc).View(rec, httptest.NewRequest(http.MethodGet, "/api/drift/view?"+query, nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var rest map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rest))
		require.Equal(t, rest, got, query)
		require.EqualValues(t, 0, got["unknown_account"], query)
	}

	all := fencedBody(t, callTool(t, viewerCtx(), h, toolSummarizeDrift, nil))
	require.EqualValues(t, 15, all["total"])
	providers := map[string]any{}
	for _, p := range all["facets"].(map[string]any)["providers"].([]any) {
		f := p.(map[string]any)
		providers[f["value"].(string)] = f["count"]
	}
	require.EqualValues(t, 3, providers["github"])
	gh := fencedBody(t, callTool(t, viewerCtx(), h, toolSummarizeDrift, map[string]any{"provider": "github"}))
	require.EqualValues(t, 3, gh["total"])
	none := fencedBody(t, callTool(t, viewerCtx(), h, toolSummarizeDrift, map[string]any{"account": "(none)"}))
	require.EqualValues(t, 3, none["total"], "(none) selects the changes with no account")

	// A limited credential still has them withheld, and is told how many.
	scoped := fencedBody(t, callTool(t, limitedCtx(auth.CredentialLimits{Accounts: []string{"222222222222"}}), h, toolSummarizeDrift, nil))
	require.EqualValues(t, 4, scoped["total"])
	require.EqualValues(t, 3, scoped["unknown_account"])
}

// mute_drift's dry run counts, for an account-limited caller, only the
// changes of its accounts: never another account's, and never a change with
// no account. An account-limited credential cannot call mute_drift at all;
// the dry run's own scoping is the second line behind that refusal.
func TestMuteDriftDryRun_CountsOnlyTheCredentialsAccounts(t *testing.T) {
	store := &memMuteStore{}
	svc := asset.NewDriftViewService(staticDriftWindow{withAccountless(driftViewWindow())}, store)
	h := newHandler().WithDriftView(svc)
	unlimited := fencedBody(t, callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{"asset_type": "ebs_volume", "dry_run": true}))
	require.EqualValues(t, 12, unlimited["matches"])
	pkgs := fencedBody(t, callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{"asset_type": "package", "dry_run": true}))
	require.EqualValues(t, 3, pkgs["matches"])

	limited := limitedCtx(auth.CredentialLimits{Accounts: []string{"222222222222"}})
	resp := callTool(t, limited, h, toolMuteDrift, map[string]any{"asset_type": "ebs_volume", "dry_run": true})
	require.NotNil(t, resp.Error, "an account-limited credential cannot call mute_drift")

	scopedAdmin := auth.ContextWithUser(limited, auth.User{ID: "u1", Email: "a@b.example", Role: auth.RoleAdmin})
	dry := func(assetType string) int {
		out, err := h.tools[toolMuteDrift].handler(scopedAdmin, map[string]any{"asset_type": assetType, "dry_run": true})
		require.NoError(t, err)
		return out.(asset.DriftMutePreviewResponse).Matches
	}
	require.Equal(t, 4, dry("ebs_volume"))
	require.Equal(t, 0, dry("package"), "a change with no account is outside every account limit")
	require.Zero(t, store.calls, "a dry run stores nothing")
}

func TestSummarizeDrift_InvalidParams(t *testing.T) {
	h, _, _ := driftViewSetup()
	for name, args := range map[string]map[string]any{
		"day unit":    {"since": "7d"},
		"bad kind":    {"kind": "exposed"},
		"bad view":    {"view": "tree"},
		"bad group":   {"group": "!!"},
		"limit type":  {"limit": "ten"},
		"limit big":   {"limit": 501},
		"bool type":   {"exposed": "yes"},
		"list as int": {"type": 3},
	} {
		resp := callTool(t, viewerCtx(), h, toolSummarizeDrift, args)
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeInvalidParams, resp.Error.Code, name)
	}
}

func TestMuteDrift_HidesFromSummarizeAndIsCounted(t *testing.T) {
	h, _, store := driftViewSetup()
	m := fencedBody(t, callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{
		"asset_type": "ebs_volume", "account_id": "222222222222", "name_mask": "vol-#", "reason": "churn",
	}))
	require.Equal(t, "a@b.example", m["created_by"])

	got := fencedBody(t, callTool(t, viewerCtx(), h, toolSummarizeDrift, nil))
	require.EqualValues(t, 8, got["total"])
	require.EqualValues(t, 4, got["hidden"], "a hidden change is counted, never dropped")

	list := fencedBody(t, callTool(t, viewerCtx(), h, toolListDriftMutes, nil))
	require.Len(t, list["mutes"], 1)

	fencedBody(t, callTool(t, adminCtx(), h, toolUnmuteDrift, map[string]any{"id": m["id"]}))
	require.Empty(t, store.mutes)
	resp := callTool(t, adminCtx(), h, toolUnmuteDrift, map[string]any{"id": m["id"]})
	require.Equal(t, codeInvalidParams, resp.Error.Code)

	resp = callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{"asset_type": "ebs_volume", "expires_at": "tomorrow"})
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	resp = callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{"asset_type": "ebs_volume", "kind": "new_exposure", "account_id": "222222222222"})
	require.Equal(t, codeInvalidParams, resp.Error.Code, "a mute of new exposures needs confirm_exposure")

	// dry_run says what a rule would hide and stores nothing.
	calls := store.calls
	dry := fencedBody(t, callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{"asset_type": "ebs_volume", "account_id": "222222222222", "dry_run": true}))
	require.EqualValues(t, 4, dry["matches"])
	require.Equal(t, calls, store.calls)
	resp = callTool(t, adminCtx(), h, toolMuteDrift, map[string]any{"asset_type": ""})
	require.Equal(t, codeInvalidParams, resp.Error.Code)
}

func TestMuteDrift_NonAdmin_403(t *testing.T) {
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "anonymous": context.Background()} {
		h, _, store := driftViewSetup()
		for _, call := range []struct {
			tool string
			args map[string]any
		}{
			{toolMuteDrift, map[string]any{"asset_type": "ebs_volume"}},
			{toolUnmuteDrift, map[string]any{"id": "00000000-0000-0000-0000-000000000001"}},
		} {
			resp := callTool(t, ctx, h, call.tool, call.args)
			require.NotNil(t, resp.Error, name)
			require.Equal(t, codeForbidden, resp.Error.Code, name)
		}
		require.Zero(t, store.calls, "%s: the store is never reached", name)
	}
}
