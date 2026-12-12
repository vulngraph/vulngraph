//go:build integration

package mcpauth

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// itFlow registers a client, runs one consent and returns the service, the
// person's context, the client and the code.
func itFlow(t *testing.T, role Role, limits auth.CredentialLimits) (*Service, context.Context, Client, string, string) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	email := "mcpauth-it-" + time.Now().Format("150405.000000") + "@example.com"
	user, err := auth.NewPGRepo(pool, nil).CreateUser(ctx, email, "fake-hash", auth.RoleAdmin)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM users WHERE id = $1", user.ID) })

	svc, err := NewService(NewPGRepo(pool), "https://vg.example")
	require.NoError(t, err)
	svc.WithKnownTools(func(n string) bool { return n == "run_cypher" })
	c, err := svc.Register(ctx, "Test client", []string{"http://127.0.0.1:5000/cb"}, "none", nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE id = $1", c.ID) })

	verifier := strings.Repeat("v", 50)
	req, _, err := svc.Authorize(ctx, AuthorizeParams{
		ResponseType: "code", ClientID: c.ID, RedirectURI: "http://127.0.0.1:61000/cb", State: "st",
		CodeChallenge: challengeFor(verifier), CodeChallengeMethod: "S256", Scope: ScopeAdmin, Resource: "https://vg.example/api/mcp",
	})
	require.NoError(t, err)
	person := auth.ContextWithUser(ctx, auth.User{ID: user.ID, Email: email, Role: auth.RoleAdmin})
	pending, err := svc.GetRequest(person, req.ID)
	require.NoError(t, err)
	require.Equal(t, "Test client", pending.ClientName)
	require.Equal(t, RoleAdmin, pending.Role)

	to, err := svc.Approve(person, req.ID, Approval{Role: role, Limits: limits})
	require.NoError(t, err)
	u, err := url.Parse(to)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:61000", u.Host, "the code goes to the port the client asked with")
	require.Equal(t, "st", u.Query().Get("state"))
	require.Equal(t, "https://vg.example", u.Query().Get("iss"))
	_, err = svc.Approve(person, req.ID, Approval{Role: role})
	require.ErrorIs(t, err, ErrNotFound, "a consent is decided once")
	return svc, person, c, u.Query().Get("code"), verifier
}

// The whole flow on Postgres: register, consent, code for tokens, the token
// authenticates with the chosen role and limits, refresh rotates, a replayed
// refresh token revokes the grant, and revocation ends the access token.
func TestMCPAuth_Flow(t *testing.T) {
	svc, person, c, code, verifier := itFlow(t, RoleRead, auth.CredentialLimits{Tools: []string{"run_cypher"}, Accounts: []string{"111"}})
	ctx := context.Background()
	redirect := "http://127.0.0.1:61000/cb"

	_, err := svc.ExchangeCode(ctx, c.ID, code, redirect, strings.Repeat("w", 50), "https://vg.example/api/mcp")
	require.Error(t, err, "a wrong verifier is refused")
	_, err = svc.ExchangeCode(ctx, c.ID, code, redirect, verifier, "")
	require.Error(t, err, "the code was spent by the failed attempt")
	require.Contains(t, err.Error(), ErrCodeInvalidGrant)
	gs, err := svc.ListGrants(person, false)
	require.NoError(t, err)
	require.Empty(t, gs, "presenting a spent code again revokes its grant")

	svc, person, c, code, verifier = itFlow(t, RoleRead, auth.CredentialLimits{Tools: []string{"run_cypher"}, Accounts: []string{"111"}})
	tok, err := svc.ExchangeCode(ctx, c.ID, code, redirect, verifier, "https://vg.example")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(tok.AccessToken, AccessTokenPrefix))
	require.Equal(t, ScopeRead, tok.Scope)
	rec, err := TokenAuthenticator{Svc: svc}.Verify(ctx, tok.AccessToken)
	require.NoError(t, err)
	require.Equal(t, "read", rec.Scope, "the role the person chose, not the admin the client asked for")
	require.Equal(t, []string{"run_cypher"}, rec.Limits.Tools)
	require.Equal(t, []string{"111"}, rec.Limits.Accounts)
	require.NotEmpty(t, rec.OAuthGrantID)

	next, err := svc.Refresh(ctx, c.ID, tok.RefreshToken, "")
	require.NoError(t, err)
	require.NotEqual(t, tok.RefreshToken, next.RefreshToken)
	_, err = TokenAuthenticator{Svc: svc}.Verify(ctx, next.AccessToken)
	require.NoError(t, err)
	_, err = svc.Refresh(ctx, c.ID, tok.RefreshToken, "")
	require.Error(t, err, "a rotated refresh token is spent")
	_, err = TokenAuthenticator{Svc: svc}.Verify(ctx, next.AccessToken)
	require.Error(t, err, "replaying it revoked the grant and every token under it")

	svc, person, c, code, verifier = itFlow(t, RoleAdmin, auth.CredentialLimits{})
	tok, err = svc.ExchangeCode(ctx, c.ID, code, redirect, verifier, "")
	require.NoError(t, err)
	gs, err = svc.ListGrants(person, false)
	require.NoError(t, err)
	require.Len(t, gs, 1)
	_, err = svc.Revoke(person, gs[0].ID)
	require.NoError(t, err)
	_, err = TokenAuthenticator{Svc: svc}.Verify(ctx, tok.AccessToken)
	require.Error(t, err, "revoking a grant ends its access token at once")
}

// A person cannot grant more than they hold or the client asked for.
func TestMCPAuth_ApproveCapsTheRole(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	email := "mcpauth-cap-" + time.Now().Format("150405.000000") + "@example.com"
	user, err := auth.NewPGRepo(pool, nil).CreateUser(ctx, email, "fake-hash", auth.RoleViewer)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM users WHERE id = $1", user.ID) })
	svc, err := NewService(NewPGRepo(pool), "https://vg.example")
	require.NoError(t, err)
	c, err := svc.Register(ctx, "cap", []string{"https://client.example/cb"}, "", nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE id = $1", c.ID) })
	ask := func(scope string) string {
		req, _, err := svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: c.ID, RedirectURI: "https://client.example/cb",
			CodeChallenge: challengeFor(strings.Repeat("x", 43)), CodeChallengeMethod: "S256", Scope: scope})
		require.NoError(t, err)
		return req.ID
	}
	viewer := auth.ContextWithUser(ctx, auth.User{ID: user.ID, Role: auth.RoleViewer})
	_, err = svc.Approve(viewer, ask(ScopeAdmin), Approval{Role: RoleAdmin})
	require.ErrorIs(t, err, ErrForbidden, "a viewer grants no more than read")
	_, err = svc.Approve(viewer, ask(ScopeRead), Approval{Role: RoleWrite})
	require.ErrorIs(t, err, ErrForbidden, "nor more than the client asked for")
	_, err = svc.Approve(viewer, ask(ScopeRead), Approval{Role: RoleRead, Limits: auth.CredentialLimits{Tools: []string{}}})
	require.ErrorIs(t, err, auth.ErrInvalidLimits)
	to, err := svc.Approve(viewer, ask(ScopeRead), Approval{Role: RoleRead})
	require.NoError(t, err)
	require.Contains(t, to, "https://client.example/cb?")

	_, redirect, err := svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: c.ID, RedirectURI: "https://evil.example/cb",
		CodeChallenge: challengeFor(strings.Repeat("x", 43)), CodeChallengeMethod: "S256"})
	require.Error(t, err)
	require.Empty(t, redirect, "an unregistered redirect URI is never redirected to")
	_, redirect, err = svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: c.ID, RedirectURI: "https://client.example/cb"})
	require.Error(t, err, "PKCE is required")
	require.Equal(t, "https://client.example/cb", redirect)
	_, _, err = svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: c.ID, RedirectURI: "https://client.example/cb",
		CodeChallenge: challengeFor(strings.Repeat("x", 43)), CodeChallengeMethod: "S256", Resource: "https://other.example/api/mcp"})
	require.ErrorContains(t, err, ErrCodeInvalidTarget)
}

// A client holds at most MaxPendingRequests open consents, and a client that
// never got a grant is swept after UnusedClientTTL.
func TestMCPAuth_PendingCapAndUnusedClientSweep(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	svc, err := NewService(NewPGRepo(pool), "https://vg.example")
	require.NoError(t, err)
	c, err := svc.Register(ctx, "flood", []string{"https://client.example/cb"}, "", nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE id = $1", c.ID) })
	ask := func() error {
		_, _, err := svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: c.ID, RedirectURI: "https://client.example/cb",
			CodeChallenge: challengeFor(strings.Repeat("x", 43)), CodeChallengeMethod: "S256"})
		return err
	}
	for range MaxPendingRequests {
		require.NoError(t, ask())
	}
	require.ErrorContains(t, ask(), ErrCodeTemporarilyUnavail)

	old, err := svc.Register(ctx, "abandoned", []string{"https://client.example/cb"}, "", nil, nil)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE oauth_clients SET created_at = now() - interval '2 days' WHERE id = $1", old.ID)
	require.NoError(t, err)
	svc.now = func() time.Time { return time.Now().Add(time.Hour) } // the flood's consents have expired
	require.NoError(t, svc.Sweep(ctx))
	_, err = NewPGRepo(pool).GetClient(ctx, old.ID)
	require.ErrorIs(t, err, ErrNotFound, "a client that never got a grant is swept")
	_, err = NewPGRepo(pool).GetClient(ctx, c.ID)
	require.NoError(t, err, "a client registered within the day is kept")
}
