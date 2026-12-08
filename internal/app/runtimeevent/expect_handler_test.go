package runtimeevent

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
)

type fakeExpecter struct {
	set     NewExpectation
	setErr  error
	confErr error
	clrErr  error
	gotBy   string
	gotKey  MarkKey
}

func (f *fakeExpecter) Set(_ context.Context, in NewExpectation) (Expectation, error) {
	f.set = in
	if f.setErr != nil {
		return Expectation{}, f.setErr
	}
	return Expectation{
		AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Reason: in.Reason, SetBy: in.SetBy,
		AuthorKind: AuthorPerson, Status: StatusConfirmed, SetAt: expectNow, ExpiresAt: in.ExpiresAt,
		ConfirmedBy: in.SetBy,
	}, nil
}

func (f *fakeExpecter) Confirm(_ context.Context, k MarkKey, by string) (Expectation, error) {
	f.gotKey, f.gotBy = k, by
	if f.confErr != nil {
		return Expectation{}, f.confErr
	}
	return Expectation{AssetID: k.AssetID, Revision: "22222222-2222-4222-8222-222222222222", Source: k.Source, Rule: k.Rule, Status: StatusConfirmed, SetAt: expectNow, ExpiresAt: expectNow.Add(time.Hour)}, nil
}

func (f *fakeExpecter) Clear(_ context.Context, k MarkKey) error {
	f.gotKey = k
	return f.clrErr
}

const rev = "11111111-1111-4111-8111-111111111111"

func doExpect(h *Handler, method, path, body string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/assets/{id}/runtime-events/expected", h.SetExpected)
	mux.HandleFunc("POST /api/assets/{id}/runtime-events/expected/confirm", h.ConfirmExpected)
	mux.HandleFunc("DELETE /api/assets/{id}/runtime-events/expected", h.ClearExpected)
	req := httptest.NewRequestWithContext(sessionCtx("admin"), method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

const expectedPath = "/api/assets/prod%2Fdeployment%2Fshop%2Fweb/runtime-events/expected"

func TestSetExpected(t *testing.T) {
	f := &fakeExpecter{}
	h := NewHandler(nil, nil).WithExpectations(f)
	rec := doExpect(h, http.MethodPut, expectedPath,
		`{"source":"falco","rule":"Terminal shell in container","reason":"release job","expires_at":"2027-01-01T00:00:00Z"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "prod/deployment/shop/web", f.set.AssetID)
	require.Equal(t, "u@x.example", f.set.SetBy, "the author comes from the session")
	require.False(t, f.set.Agent, "the service decides on an API key")
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "falco", got["source"])
	require.Equal(t, "Terminal shell in container", got["rule"])
	require.Equal(t, "confirmed", got["status"])
	require.Equal(t, "u@x.example", got["confirmed_by"])
	require.Equal(t, "2027-01-01T00:00:00Z", got["expires_at"])
	require.Equal(t, false, got["expired"])
	require.Equal(t, "prod/deployment/shop/web", got["asset_id"], "the response names the asset the mark is on, once")
}

func TestSetExpected_Errors(t *testing.T) {
	good := `{"source":"falco","rule":"r","reason":"x","expires_at":"2027-01-01T00:00:00Z"}`
	tests := []struct {
		name string
		body string
		err  error
		want int
	}{
		{"not JSON", `nope`, nil, http.StatusBadRequest},
		{"source", good, ErrInvalidSource, http.StatusBadRequest},
		{"rule", good, ErrInvalidRule, http.StatusBadRequest},
		{"reason", good, ErrInvalidReason, http.StatusBadRequest},
		{"no expiry", good, ErrExpiryMissing, http.StatusBadRequest},
		{"past expiry", good, ErrExpiryInPast, http.StatusBadRequest},
		{"far expiry", good, ErrExpiryTooFar, http.StatusBadRequest},
		{"agent expiry", good, ErrAgentExpiryTooFar, http.StatusBadRequest},
		{"unknown asset", good, asset.ErrNotFound, http.StatusNotFound},
		{"person's mark in the way", good, ErrConfirmedMarkExists, http.StatusConflict},
		{"too many marks", good, ErrTooManyMarks, http.StatusConflict},
		{"rule never observed", good, ErrRuleNotObserved, http.StatusBadRequest},
		{"pod with an owner", good, &PodOwnerError{Owner: "prod/deployment/shop/web"}, http.StatusBadRequest},
		{"storage", good, errors.New("pq: secret-dsn"), http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(nil, nil).WithExpectations(&fakeExpecter{setErr: tt.err})
			rec := doExpect(h, http.MethodPut, expectedPath, tt.body)
			require.Equal(t, tt.want, rec.Code, rec.Body.String())
			require.NotContains(t, rec.Body.String(), "secret-dsn")
		})
	}
}

func TestConfirmExpected(t *testing.T) {
	f := &fakeExpecter{}
	h := NewHandler(nil, nil).WithExpectations(f)
	rec := doExpect(h, http.MethodPost, expectedPath+"/confirm", `{"source":"tetragon","rule":"egress","revision":"`+rev+`"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, MarkKey{AssetID: "prod/deployment/shop/web", Source: "tetragon", Rule: "egress", Revision: rev}, f.gotKey)
	require.Equal(t, "u@x.example", f.gotBy)

	for name, tc := range map[string]struct {
		err  error
		body string
		want int
	}{
		"api key":      {ErrNeedsPerson, `{"source":"falco","rule":"r"}`, http.StatusForbidden},
		"no such mark": {ErrExpectationNotFound, `{"source":"falco","rule":"r"}`, http.StatusNotFound},
		"changed":      {ErrStaleRevision, `{"source":"falco","rule":"r","revision":"x"}`, http.StatusConflict},
		"no revision":  {ErrInvalidRevision, `{"source":"falco","rule":"r"}`, http.StatusBadRequest},
		"bad body":     {nil, `[`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler(nil, nil).WithExpectations(&fakeExpecter{confErr: tc.err})
			require.Equal(t, tc.want, doExpect(h, http.MethodPost, expectedPath+"/confirm", tc.body).Code)
		})
	}
}

func TestClearExpected(t *testing.T) {
	f := &fakeExpecter{}
	h := NewHandler(nil, nil).WithExpectations(f)
	rec := doExpect(h, http.MethodDelete, expectedPath+"?source=falco&rule=Terminal+shell+in+container&revision="+rev, "")
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, MarkKey{AssetID: "prod/deployment/shop/web", Source: "falco", Rule: "Terminal shell in container", Revision: rev}, f.gotKey)

	h = NewHandler(nil, nil).WithExpectations(&fakeExpecter{clrErr: ErrStaleRevision})
	stale := doExpect(h, http.MethodDelete, expectedPath+"?source=falco&rule=r&revision="+rev, "")
	require.Equal(t, http.StatusConflict, stale.Code)
	require.Contains(t, stale.Body.String(), "changed since you read it")

	h = NewHandler(nil, nil).WithExpectations(&fakeExpecter{clrErr: ErrExpectationNotFound})
	require.Equal(t, http.StatusNotFound, doExpect(h, http.MethodDelete, expectedPath+"?source=falco&rule=r", "").Code)
	h = NewHandler(nil, nil).WithExpectations(&fakeExpecter{clrErr: ErrNeedsPerson})
	require.Equal(t, http.StatusForbidden, doExpect(h, http.MethodDelete, expectedPath+"?source=falco&rule=r", "").Code)
}
