package mcpauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

const (
	ownerID = "6f1c9e1a-1b2c-4d5e-8f90-123456789abc"
	otherID = "7a2d0f2b-2c3d-4e6f-9a01-23456789abcd"
)

func personCtx(id string, role auth.Role) context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: id, Role: role})
}

// bypassCtx is the context a request carries after BYPASS_AUTH's
// RequireAuth: the synthetic admin, who has an id and the admin role.
func bypassCtx(t *testing.T) context.Context {
	t.Helper()
	var ctx context.Context
	auth.NewHandlerBypass().RequireAuth(func(_ http.ResponseWriter, r *http.Request) {
		ctx = r.Context()
	})(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/oauth/grants", nil))
	require.NotNil(t, ctx)
	u, ok := auth.UserFromContext(ctx)
	require.True(t, ok)
	require.NotEmpty(t, u.ID, "the synthetic admin has an id, so the no-user check alone would pass it")
	require.Equal(t, auth.RoleAdmin, u.Role, "and the admin role, so the admin check alone would pass it")
	return ctx
}

// testFlow is one consent approved by ownerID, with its code unredeemed.
type testFlow struct {
	svc      *Service
	repo     *fakeRepo
	audit    *fakeAudit
	client   Client
	grantID  string
	code     string
	verifier string
	redirect string
}

func newFlow(t *testing.T, ownerRole auth.Role) testFlow {
	t.Helper()
	repo, audit := newFakeRepo(), &fakeAudit{}
	svc, err := NewService(repo, "https://vg.example")
	require.NoError(t, err)
	svc.WithAudit(audit)
	ctx := context.Background()
	c, err := svc.Register(ctx, "Test client", []string{"http://127.0.0.1:5000/cb"}, "none", nil, nil)
	require.NoError(t, err)
	f := testFlow{svc: svc, repo: repo, audit: audit, client: c, verifier: strings.Repeat("v", 50), redirect: "http://127.0.0.1:61000/cb"}
	req, _, err := svc.Authorize(ctx, AuthorizeParams{
		ResponseType: "code", ClientID: c.ID, RedirectURI: f.redirect, CodeChallenge: challengeFor(f.verifier),
		CodeChallengeMethod: "S256", Scope: ScopeRead,
	})
	require.NoError(t, err)
	to, err := svc.Approve(personCtx(ownerID, ownerRole), req.ID, Approval{Role: RoleRead})
	require.NoError(t, err)
	u, err := url.Parse(to)
	require.NoError(t, err)
	f.code = u.Query().Get("code")
	require.Len(t, repo.grants, 1)
	for id := range repo.grants {
		f.grantID = id
	}
	return f
}

func (f testFlow) exchange(clientID, redirect, verifier, resource string) (Tokens, error) {
	return f.svc.ExchangeCode(context.Background(), clientID, f.code, redirect, verifier, resource)
}

func requireOAuthCode(t *testing.T, err error, code string) {
	t.Helper()
	var oe *OAuthError
	require.ErrorAs(t, err, &oe)
	require.Equal(t, code, oe.Code)
}

// A code is redeemed only by the client it was issued to, at the redirect
// URI and with the verifier of its authorization request, for this resource
// and before it expires. Each refusal issues nothing.
func TestExchangeCode_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		clientID, redirect, verifier, resource string
		later                                  time.Duration
		want                                   string
	}{
		"another client":   {clientID: "vgc_other", want: ErrCodeInvalidGrant},
		"another redirect": {redirect: "http://127.0.0.1:61001/cb", want: ErrCodeInvalidGrant},
		"another verifier": {verifier: strings.Repeat("w", 50), want: ErrCodeInvalidGrant},
		"another resource": {resource: "https://other.example/api/mcp", want: ErrCodeInvalidTarget},
		"expired":          {later: CodeTTL + time.Second, want: ErrCodeInvalidGrant},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFlow(t, auth.RoleAdmin)
			if tc.clientID == "" {
				tc.clientID = f.client.ID
			}
			if tc.redirect == "" {
				tc.redirect = f.redirect
			}
			if tc.verifier == "" {
				tc.verifier = f.verifier
			}
			if tc.later > 0 {
				f.svc.now = func() time.Time { return time.Now().Add(tc.later) }
			}
			tok, err := f.exchange(tc.clientID, tc.redirect, tc.verifier, tc.resource)
			requireOAuthCode(t, err, tc.want)
			assert.Empty(t, tok.AccessToken)
			for _, s := range f.repo.secrets {
				assert.Equal(t, kindCode, s.kind, "a refused exchange stores no token")
			}
		})
	}
}

// An expired code is not a replay: the grant stays. A spent one presented
// again is, and revokes it.
func TestExchangeCode_OnlyASpentCodeRevokes(t *testing.T) {
	f := newFlow(t, auth.RoleAdmin)
	f.svc.now = func() time.Time { return time.Now().Add(CodeTTL + time.Second) }
	_, err := f.exchange(f.client.ID, f.redirect, f.verifier, "")
	requireOAuthCode(t, err, ErrCodeInvalidGrant)
	assert.False(t, f.repo.grants[f.grantID].revoked, "an expired code revokes nothing")
	assert.NotContains(t, f.audit.actions, AuditReplay)

	f = newFlow(t, auth.RoleAdmin)
	tok, err := f.exchange(f.client.ID, f.redirect, f.verifier, "https://vg.example/api/mcp")
	require.NoError(t, err)
	_, err = f.svc.Verify(context.Background(), tok.AccessToken)
	require.NoError(t, err)
	_, err = f.exchange(f.client.ID, f.redirect, f.verifier, "")
	requireOAuthCode(t, err, ErrCodeInvalidGrant)
	assert.True(t, f.repo.grants[f.grantID].revoked, "a code presented twice revokes its grant")
	assert.Contains(t, f.audit.actions, AuditReplay)
	_, err = f.svc.Verify(context.Background(), tok.AccessToken)
	assert.ErrorIs(t, err, ErrNotFound, "and the token issued for it")
}

// When the store cannot say whether a refused secret was spent, nothing is
// revoked, and the failure is logged at error: a replay may have gone
// unanswered.
func TestRevokeReplayed_LogsALookupFailure(t *testing.T) {
	var buf bytes.Buffer
	prev := zlog.Logger
	zlog.Logger = zerolog.New(&buf)
	t.Cleanup(func() { zlog.Logger = prev })

	f := newFlow(t, auth.RoleAdmin)
	_, err := f.exchange(f.client.ID, f.redirect, f.verifier, "")
	require.NoError(t, err)
	f.repo.spentGrantErr = errors.New("connection reset")
	_, err = f.exchange(f.client.ID, f.redirect, f.verifier, "")
	requireOAuthCode(t, err, ErrCodeInvalidGrant)
	assert.False(t, f.repo.grants[f.grantID].revoked)
	assert.Contains(t, buf.String(), `"level":"error"`)
	assert.Contains(t, buf.String(), "connection reset")
}

// Only an unknown client is invalid_client; a store failure is a server
// error, not a reason to tell a registered client it does not exist.
func TestAuthorize_StoreFailureIsNotInvalidClient(t *testing.T) {
	repo := newFakeRepo()
	svc, err := NewService(repo, "https://vg.example")
	require.NoError(t, err)
	_, _, err = svc.Authorize(context.Background(), AuthorizeParams{ClientID: "vgc_unknown"})
	requireOAuthCode(t, err, ErrCodeInvalidClient)

	repo.getClientErr = errors.New("connection reset")
	_, _, err = svc.Authorize(context.Background(), AuthorizeParams{ClientID: "vgc_unknown"})
	require.Error(t, err)
	var oe *OAuthError
	assert.False(t, errors.As(err, &oe), "a store failure is not an OAuth refusal")
}

func TestAuthorize_PendingCap(t *testing.T) {
	f := newFlow(t, auth.RoleAdmin)
	ask := func() error {
		_, _, err := f.svc.Authorize(context.Background(), AuthorizeParams{
			ResponseType: "code", ClientID: f.client.ID, RedirectURI: f.redirect,
			CodeChallenge: challengeFor(f.verifier), CodeChallengeMethod: "S256",
		})
		return err
	}
	for range MaxPendingRequests {
		require.NoError(t, ask())
	}
	requireOAuthCode(t, ask(), ErrCodeTemporarilyUnavail)
}

// A client name is printable: no control, bidi, zero-width, private-use or
// separator character, and valid UTF-8.
func TestRegister_ClientNames(t *testing.T) {
	svc, err := NewService(newFakeRepo(), "https://vg.example")
	require.NoError(t, err)
	for name, ok := range map[string]bool{
		"Claude Code":                true,
		"Café ☕ 客户端":                 true,
		"  padded  ":                 true,
		"":                           false,
		"Good\u202egnp.exe":          false, // right-to-left override
		"Cla\u200bude":               false, // zero-width space
		"Claude\u2066Code":           false, // left-to-right isolate
		"next\u0085line":             false, // C1 control
		"private\ue000use":           false,
		"line\u2028separator":        false,
		"tab\tbed":                   false,
		"bad\xffutf8":                false,
		strings.Repeat("a", 101):     false,
		strings.Repeat("é", 100):     true,
		"\u3164":                     false, // Hangul filler
		"\u2800 \u2800":              false, // braille blank
		"\u115f\u1160\uffa0":         false,
		"\u3000":                     false, // ideographic space
		"\u0301\u0301":               false, // marks on nothing
		"Vie\u0302\u0301t":           true,  // stacked diacritics
		"Z\u0300\u0301\u0302\u0303o": false, // a combining-mark pile
		"\u3164Claude\u3164":         true,
	} {
		_, err := svc.Register(context.Background(), name, []string{"https://client.example/cb"}, "", nil, nil)
		if ok {
			assert.NoError(t, err, "%q", name)
		} else {
			requireOAuthCode(t, err, ErrCodeInvalidClientMeta)
		}
	}
}

// Only the owner, or an admin, revokes a grant.
func TestRevoke_NonOwnerCannotRevoke(t *testing.T) {
	f := newFlow(t, auth.RoleAnalyst)
	_, err := f.svc.Revoke(personCtx(otherID, auth.RoleAnalyst), f.grantID)
	assert.ErrorIs(t, err, ErrNotFound, "another person's grant is not theirs to see")
	assert.False(t, f.repo.grants[f.grantID].revoked)
	_, err = f.svc.Revoke(personCtx(ownerID, auth.RoleAnalyst), f.grantID)
	require.NoError(t, err)
	assert.True(t, f.repo.grants[f.grantID].revoked)

	f = newFlow(t, auth.RoleAnalyst)
	_, err = f.svc.Revoke(personCtx(otherID, auth.RoleAdmin), f.grantID)
	require.NoError(t, err, "an admin revokes anyone's")
	assert.True(t, f.repo.grants[f.grantID].revoked)
}

func serve(h http.HandlerFunc, ctx context.Context, method, target string, pathID string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil).WithContext(ctx)
	if pathID != "" {
		r.SetPathValue("id", pathID)
	}
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

// Everyone's grants are an admin's to list; the handler checks the role
// itself, since the route is open to every signed-in person.
func TestListGrants_NonAdmin_403(t *testing.T) {
	f := newFlow(t, auth.RoleAnalyst)
	h := NewHandler(f.svc, nil, nil)
	rec := serve(h.ListGrants, personCtx(otherID, auth.RoleAnalyst), http.MethodGet, "/api/oauth/grants?all=true", "")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Empty(t, f.repo.listedAnyUser, "nothing is read for a refused caller")

	rec = serve(h.ListGrants, personCtx(otherID, auth.RoleAnalyst), http.MethodGet, "/api/oauth/grants", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), f.grantID, "a person lists only their own")

	rec = serve(h.ListGrants, personCtx(otherID, auth.RoleAdmin), http.MethodGet, "/api/oauth/grants?all=true", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), f.grantID)
	assert.Equal(t, []bool{false, true}, f.repo.listedAnyUser)
}

func TestListClients_NonAdmin_403(t *testing.T) {
	f := newFlow(t, auth.RoleAnalyst)
	h := NewHandler(f.svc, nil, nil)
	rec := serve(h.ListClients, personCtx(ownerID, auth.RoleAnalyst), http.MethodGet, "/api/oauth/clients", "")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.NotContains(t, rec.Body.String(), f.client.ID)

	rec = serve(h.ListClients, personCtx(otherID, auth.RoleAdmin), http.MethodGet, "/api/oauth/clients", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), f.client.ID)
	assert.Contains(t, rec.Body.String(), `"live_grants":1`)
}

// Removing a client is an admin's, and ends every grant and token under it.
func TestDeleteClient_NonAdmin_403(t *testing.T) {
	f := newFlow(t, auth.RoleAnalyst)
	tok, err := f.exchange(f.client.ID, f.redirect, f.verifier, "")
	require.NoError(t, err)
	h := NewHandler(f.svc, nil, nil)
	rec := serve(h.DeleteClient, personCtx(ownerID, auth.RoleAnalyst), http.MethodDelete, "/api/oauth/clients/x", f.client.ID)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, f.repo.clients, f.client.ID)

	rec = serve(h.DeleteClient, personCtx(otherID, auth.RoleAdmin), http.MethodDelete, "/api/oauth/clients/x", "not-a-client-id")
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = serve(h.DeleteClient, personCtx(otherID, auth.RoleAdmin), http.MethodDelete, "/api/oauth/clients/x", f.client.ID)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.NotContains(t, f.repo.clients, f.client.ID)
	assert.Contains(t, f.audit.actions, AuditDeleteClnt)
	_, err = f.svc.Verify(context.Background(), tok.AccessToken)
	assert.ErrorIs(t, err, ErrNotFound, "the client's tokens end with it")
}

// The consent page says "a program on your own computer" only for an http
// listener on a loopback host: a native app's scheme with host localhost
// goes to whichever app claims the scheme.
func TestConsentLoopbackIsHTTPOnly(t *testing.T) {
	for redirect, loopback := range map[string]bool{
		"http://127.0.0.1:5000/cb":  true,
		"http://localhost:5000/cb":  true,
		"cursor://localhost/cb":     false,
		"com.example.app://[::1]/x": false,
		"https://localhost/cb":      false,
		"https://client.example/cb": false,
	} {
		repo := newFakeRepo()
		svc, err := NewService(repo, "https://vg.example")
		require.NoError(t, err)
		repo.clients["vgc_1"] = Client{ID: "vgc_1", Name: "c"}
		repo.requests[ownerID] = AuthRequest{ID: ownerID, ClientID: "vgc_1", RedirectURI: redirect, Role: RoleRead, ExpiresAt: time.Now().Add(time.Minute)}
		rec := serve(NewHandler(svc, nil, nil).GetRequest, personCtx(otherID, auth.RoleViewer), http.MethodGet, "/api/oauth/requests/x", ownerID)
		require.Equal(t, http.StatusOK, rec.Code, redirect)
		if loopback {
			assert.Contains(t, rec.Body.String(), `"loopback":true`, redirect)
		} else {
			assert.Contains(t, rec.Body.String(), `"loopback":false`, redirect)
		}
	}
}

// A token request from a client that is no longer registered is told
// invalid_client, so an MCP client registers again rather than sending the
// person to a consent page that cannot know it. A spent secret it presents
// is still treated as a replay.
func TestTokenRequestFromAGoneClientIsInvalidClient(t *testing.T) {
	f := newFlow(t, auth.RoleAdmin)
	tok, err := f.exchange(f.client.ID, f.redirect, f.verifier, "")
	require.NoError(t, err)
	delete(f.repo.clients, f.client.ID)
	_, err = f.svc.Refresh(context.Background(), f.client.ID, tok.RefreshToken+"x", "")
	requireOAuthCode(t, err, ErrCodeInvalidClient)
	_, err = f.exchange(f.client.ID, f.redirect, f.verifier, "")
	requireOAuthCode(t, err, ErrCodeInvalidClient)
	assert.True(t, f.repo.grants[f.grantID].revoked, "the replayed code still revoked its grant")

	f = newFlow(t, auth.RoleAdmin)
	f.svc.now = func() time.Time { return time.Now().Add(CodeTTL + time.Second) }
	_, err = f.exchange(f.client.ID, f.redirect, f.verifier, "")
	requireOAuthCode(t, err, ErrCodeInvalidGrant)
	f.repo.getClientErr = errors.New("connection reset")
	_, err = f.exchange(f.client.ID, f.redirect, f.verifier, "")
	var oe *OAuthError
	assert.False(t, errors.As(err, &oe), "a store failure is a server error")
}

// The daily registration budget keys an IPv6 client by its /64.
func TestRegistrationKey(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.7":               "203.0.113.7",
		"2001:db8:1:2:aaaa::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb:cccc::9": "2001:db8:1:2::/64",
		"::ffff:203.0.113.7":        "::ffff:203.0.113.7",
		"not-an-address":            "not-an-address",
	} {
		key := registrationKey(func(*http.Request) string { return ip })
		assert.Equal(t, want, key(httptest.NewRequest(http.MethodPost, "/oauth/register", nil)), ip)
	}
}

func TestParseExtraRedirectSchemes(t *testing.T) {
	got, err := ParseExtraRedirectSchemes(" Goose, lmstudio ,,")
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{"goose": true, "lmstudio": true}, got)
	require.NoError(t, validRedirectURI("goose://oauth/cb", got))
	require.Error(t, validRedirectURI("goose://oauth/cb", nil))
	for _, bad := range []string{"https", "javascript", "smb", "ms-msdt", "microsoft-edge", "x-apple.systempreferences", "1abc", "a b"} {
		_, err := ParseExtraRedirectSchemes(bad)
		assert.Error(t, err, bad)
	}
}
