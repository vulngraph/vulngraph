package ownerconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type fakeRepo struct {
	saved  Settings
	gets   int
	getErr error
}

func (f *fakeRepo) Get(context.Context) (Settings, error) {
	f.gets++
	return f.saved, f.getErr
}

func (f *fakeRepo) Put(_ context.Context, s Settings) (Settings, Settings, error) {
	s.UpdatedAt = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	before := f.saved
	f.saved = s
	return before, s, nil
}

type fakeSuggester struct{ counts []asset.FacetCount }

func (f fakeSuggester) OwnerKeySuggestions(context.Context) ([]asset.FacetCount, bool, error) {
	return f.counts, true, nil
}

type fakeAudit struct {
	actions []string
	details []map[string]any
}

func (f *fakeAudit) Record(_ context.Context, action, _, _ string, details map[string]any) {
	f.actions = append(f.actions, action)
	f.details = append(f.details, details)
}

func signedIn() context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "admin@example.com", Role: auth.RoleAdmin})
}

func TestPut_ValidatesTrimsAuditsAndRefreshesTheCache(t *testing.T) {
	repo := &fakeRepo{}
	audit := &fakeAudit{}
	svc := NewService(repo, asset.DefaultOwnerTagKeys).WithAudit(audit)
	saved, err := svc.Put(signedIn(), Settings{
		TagKeys: []string{"owned_by"},
		Aliases: []asset.OwnerAliasGroup{{Canonical: " product-security ", Aliases: []string{"prodsec ", "security"}}},
	})
	require.NoError(t, err)
	require.Equal(t, "admin@example.com", saved.UpdatedBy)
	require.Equal(t, "product-security", saved.Aliases[0].Canonical)
	require.Equal(t, []string{"prodsec", "security"}, saved.Aliases[0].Aliases)
	require.Equal(t, []string{AuditActionUpdate}, audit.actions)
	require.Equal(t, map[string]any{
		"before": map[string]any{"tag_keys": []string{}, "alias_groups": []map[string]any{}},
		"after": map[string]any{"tag_keys": []string{"owned_by"}, "alias_groups": []map[string]any{
			{"canonical": "product-security", "aliases": []string{"prodsec", "security"}},
		}},
	}, audit.details[0], "the row records the alias groups and tag keys before and after")

	_, err = svc.Put(signedIn(), Settings{TagKeys: []string{"squad"}})
	require.NoError(t, err)
	require.Equal(t, audit.details[0]["after"], audit.details[1]["before"], "the before value is the configuration it replaced")

	cfg, err := svc.OwnerConfig(context.Background())
	require.NoError(t, err)
	require.Zero(t, repo.gets, "a save refreshes this pod's cache without a read")
	require.Equal(t, "", cfg.Aliases.Canonical(""))
	require.Equal(t, []string{"squad"}, cfg.TagKeys)
}

func TestPut_RefusesInvalidAndAPIKeys(t *testing.T) {
	svc := NewService(&fakeRepo{}, nil)
	_, err := svc.Put(signedIn(), Settings{Aliases: []asset.OwnerAliasGroup{{Canonical: "a", Aliases: []string{"x"}}, {Canonical: "b", Aliases: []string{"x"}}}})
	require.ErrorIs(t, err, asset.ErrInvalidOwnerConfig)

	keyCtx := auth.ContextWithAPIKey(context.Background(), auth.APIKeyRecord{ID: "k1"})
	_, err = svc.Put(keyCtx, Settings{})
	require.ErrorIs(t, err, ErrNeedsPerson)
}

func TestOwnerConfig_CachesAndServesTheLastReadOnFailure(t *testing.T) {
	repo := &fakeRepo{saved: Settings{Aliases: []asset.OwnerAliasGroup{{Canonical: "data", Aliases: []string{"analytics"}}}}}
	svc := NewService(repo, nil)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	_, err := svc.OwnerConfig(context.Background())
	require.NoError(t, err)
	_, err = svc.OwnerConfig(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, repo.gets, "read once within the TTL")

	now = now.Add(cacheTTL)
	repo.getErr = errors.New("postgres down")
	cfg, err := svc.OwnerConfig(context.Background())
	require.NoError(t, err, "a configuration read before is still the operator's word")
	require.Equal(t, "data", cfg.Aliases.Canonical("analytics"))
	require.Equal(t, 2, repo.gets)
}

// Before any read succeeded, a failure is an error: resolving without the
// aliases would store unfolded owners as though none were configured.
func TestOwnerConfig_FirstReadFailureIsAnError(t *testing.T) {
	svc := NewService(&fakeRepo{getErr: errors.New("postgres down")}, nil)
	_, err := svc.OwnerConfig(context.Background())
	require.Error(t, err)
}

func TestHandler_GetPutAndSuggestions(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo, []string{"squad", "owner"}).
		WithSuggester(fakeSuggester{counts: []asset.FacetCount{{Value: "owned_by", Count: 54}}})
	h := NewHandler(svc)

	rec := httptest.NewRecorder()
	h.Get(rec, httptest.NewRequest(http.MethodGet, "/api/settings/ownership", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var got OwnerSettingsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, []string{}, got.TagKeys)
	require.Equal(t, []string{"squad", "owner"}, got.EnvTagKeys)
	require.Equal(t, []aliasGroupJSON{}, got.Aliases)
	require.Nil(t, got.UpdatedAt, "never saved")

	body := `{"tag_keys":["owned_by"],"aliases":[{"canonical":"product-security","aliases":["prodsec"]}]}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings/ownership", strings.NewReader(body)).WithContext(signedIn())
	rec = httptest.NewRecorder()
	h.Put(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, []string{"owned_by"}, got.TagKeys)
	require.Equal(t, "admin@example.com", got.UpdatedBy)
	require.NotNil(t, got.UpdatedAt)

	rec = httptest.NewRecorder()
	h.Suggestions(rec, httptest.NewRequest(http.MethodGet, "/api/settings/ownership/suggestions", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var sug OwnerKeySuggestionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sug))
	require.Equal(t, []suggestionJSON{{Key: "owned_by", Assets: 54}}, sug.Items)
	require.True(t, sug.Truncated)
}

func TestHandler_PutRejectsBadInput(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}, nil))
	for _, tc := range []struct{ name, body, detail string }{
		{"not json", `nope`, "request body must be JSON"},
		{"unknown field", `{"tag_keys":[],"alias":[]}`, "request body must be JSON"},
		{"label in two groups", `{"aliases":[{"canonical":"a","aliases":["x"]},{"canonical":"b","aliases":["x"]}]}`, `is in alias groups`},
		{"padded key", `{"tag_keys":[" owner"]}`, "blank or has surrounding spaces"},
	} {
		rec := httptest.NewRecorder()
		h.Put(rec, httptest.NewRequest(http.MethodPut, "/api/settings/ownership", strings.NewReader(tc.body)).WithContext(signedIn()))
		require.Equal(t, http.StatusBadRequest, rec.Code, tc.name)
		require.Contains(t, rec.Body.String(), tc.detail, tc.name)
		require.NotContains(t, rec.Body.String(), "Put:", tc.name)
	}

	rec := httptest.NewRecorder()
	keyCtx := auth.ContextWithAPIKey(context.Background(), auth.APIKeyRecord{ID: "k1"})
	h.Put(rec, httptest.NewRequest(http.MethodPut, "/api/settings/ownership", strings.NewReader(`{}`)).WithContext(keyCtx))
	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestHandler_SuggestionsUnwired(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(NewService(&fakeRepo{}, nil)).Suggestions(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}
