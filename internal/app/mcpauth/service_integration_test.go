//go:build integration

package mcpauth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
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

// A client holds at most MaxPendingRequests open consents, even when they
// arrive at once, and the registry cap holds under concurrent registrations.
func TestMCPAuth_CapsAreAtomic(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	svc, err := NewService(NewPGRepo(pool), "https://vg.example")
	require.NoError(t, err)
	c, err := svc.Register(ctx, "flood", []string{"https://client.example/cb"}, "", nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE id = $1", c.ID) })

	var mu sync.Mutex
	var ok, full int
	var wg sync.WaitGroup
	for range MaxPendingRequests + 30 {
		wg.Go(func() {
			_, _, err := svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: c.ID, RedirectURI: "https://client.example/cb",
				CodeChallenge: challengeFor(strings.Repeat("x", 43)), CodeChallengeMethod: "S256"})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case strings.Contains(err.Error(), ErrCodeTemporarilyUnavail):
				full++
			default:
				t.Errorf("authorize: %v", err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, MaxPendingRequests, ok, "no more than the cap, however many arrive at once")
	require.Equal(t, 30, full)

	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM oauth_clients").Scan(&n))
	repo := NewPGRepo(pool)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE name = 'race'") })
	var inserted, refused int
	for i := range 20 {
		wg.Go(func() {
			id := ClientIDPrefix + strings.Repeat("0", 30) + string(rune('a'+i/10)) + string(rune('a'+i%10))
			_, err := repo.InsertClient(ctx, Client{ID: id, Name: "race", RedirectURIs: []string{"https://client.example/cb"}}, n+5)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				inserted++
			case errors.Is(err, ErrTooManyClients):
				refused++
			default:
				t.Errorf("insert: %v", err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, 5, inserted, "the registry cap holds under concurrent registrations")
	require.Equal(t, 15, refused)
}

// The sweep deletes a client that never got a grant a day after it
// registered (a pending consent, which anyone can open, does not keep it),
// keeps one that was granted until its last grant could no longer be alive,
// and a grant is stamped on its client in the same transaction.
func TestMCPAuth_SweepKeepsGrantedClients(t *testing.T) {
	ctx := context.Background()
	svc, person, live, code, verifier := itFlow(t, RoleRead, auth.CredentialLimits{})
	_, err := svc.ExchangeCode(ctx, live.ID, code, "http://127.0.0.1:61000/cb", verifier, "")
	require.NoError(t, err)
	_, _, revoked, _, _ := itFlow(t, RoleRead, auth.CredentialLimits{})
	_, _, longAgo, _, _ := itFlow(t, RoleRead, auth.CredentialLimits{})
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	_, err = pool.Exec(ctx, "UPDATE oauth_grants SET revoked_at = now() WHERE client_id = ANY($1)", []string{revoked.ID, longAgo.ID})
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE oauth_clients SET last_granted_at = $2 WHERE id = $1", longAgo.ID, time.Now().Add(-MaxGrantAge-RefreshTokenTTL-time.Hour))
	require.NoError(t, err)

	pending, err := svc.Register(ctx, "kept alive by consents", []string{"https://client.example/cb"}, "", nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE id = $1", pending.ID) })
	_, _, err = svc.Authorize(ctx, AuthorizeParams{ResponseType: "code", ClientID: pending.ID, RedirectURI: "https://client.example/cb",
		CodeChallenge: challengeFor(strings.Repeat("x", 43)), CodeChallengeMethod: "S256"})
	require.NoError(t, err)
	fresh, err := svc.Register(ctx, "registered just now", []string{"https://client.example/cb"}, "", nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM oauth_clients WHERE id = $1", fresh.ID) })
	_, err = pool.Exec(ctx, "UPDATE oauth_clients SET created_at = now() - interval '200 days' WHERE id = ANY($1)",
		[]string{live.ID, revoked.ID, longAgo.ID, pending.ID})
	require.NoError(t, err)

	svc.now = func() time.Time { return time.Now().Add(5 * time.Minute) } // the consent is still pending
	require.NoError(t, svc.Sweep(ctx))
	repo := NewPGRepo(pool)
	_, err = repo.GetClient(ctx, pending.ID)
	require.ErrorIs(t, err, ErrNotFound, "a pending consent does not keep a client that never got a grant")
	_, err = repo.GetClient(ctx, revoked.ID)
	require.NoError(t, err, "a client granted recently is kept after its grant is swept, so it can be approved again")
	_, err = repo.GetClient(ctx, longAgo.ID)
	require.ErrorIs(t, err, ErrNotFound, "until its last grant could no longer be alive")
	_, err = repo.GetClient(ctx, live.ID)
	require.NoError(t, err, "a live grant keeps its client")
	_, err = repo.GetClient(ctx, fresh.ID)
	require.NoError(t, err, "a client registered within the day is kept")
	gs, err := svc.ListGrants(person, false)
	require.NoError(t, err)
	require.Len(t, gs, 1)

	_, err = repo.InsertGrantWithCode(ctx, Grant{ClientID: pending.ID, UserID: gs[0].UserID, Role: RoleRead, Resource: svc.Resource()},
		hashSecret("gone"), "https://client.example/cb", challengeFor(strings.Repeat("x", 43)), time.Now().Add(CodeTTL))
	require.ErrorIs(t, err, ErrNotFound, "a grant is never stored for a deleted client")
}

// A grant between spending its refresh token and storing the next one is not
// swept: a secret spent within the last minute still counts as live. Without
// it, a grant holds no live secret, is not listed and is swept.
func TestMCPAuth_SweepSparesARefreshInFlight(t *testing.T) {
	ctx := context.Background()
	svc, person, c, code, verifier := itFlow(t, RoleRead, auth.CredentialLimits{})
	_, err := svc.ExchangeCode(ctx, c.ID, code, "http://127.0.0.1:61000/cb", verifier, "")
	require.NoError(t, err)
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	grants := func() int {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM oauth_grants WHERE client_id = $1", c.ID).Scan(&n))
		return n
	}
	_, err = pool.Exec(ctx, `UPDATE oauth_secrets s SET
		used_at = CASE s.kind WHEN 'refresh' THEN now() - interval '20 seconds' WHEN 'code' THEN now() - interval '2 minutes' END,
		expires_at = CASE WHEN s.kind = 'access' THEN now() - interval '1 minute' ELSE s.expires_at END
		FROM oauth_grants g WHERE g.id = s.grant_id AND g.client_id = $1`, c.ID)
	require.NoError(t, err)
	require.NoError(t, svc.Sweep(ctx))
	require.Equal(t, 1, grants(), "a refresh token spent seconds ago keeps its grant")
	gs, err := svc.ListGrants(person, false)
	require.NoError(t, err)
	require.Empty(t, gs, "a grant with no unspent, unexpired secret is not listed as connected")

	_, err = pool.Exec(ctx, `UPDATE oauth_secrets s SET used_at = now() - interval '2 minutes'
		FROM oauth_grants g WHERE g.id = s.grant_id AND g.client_id = $1 AND s.kind = 'refresh'`, c.ID)
	require.NoError(t, err)
	require.NoError(t, svc.Sweep(ctx))
	require.Zero(t, grants(), "past the minute it is dead and swept")
}

// A disabled owner's client can neither use nor refresh its tokens, and no
// grant outlives MaxGrantAge, however often it is refreshed.
func TestMCPAuth_DisabledOwnerAndGrantAge(t *testing.T) {
	ctx := context.Background()
	svc, person, c, code, verifier := itFlow(t, RoleRead, auth.CredentialLimits{})
	tok, err := svc.ExchangeCode(ctx, c.ID, code, "http://127.0.0.1:61000/cb", verifier, "")
	require.NoError(t, err)
	u, _ := auth.UserFromContext(person)
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	_, err = pool.Exec(ctx, "UPDATE users SET disabled_at = now() WHERE id = $1", u.ID)
	require.NoError(t, err)
	_, err = svc.Verify(ctx, tok.AccessToken)
	require.ErrorIs(t, err, ErrNotFound, "a disabled owner's access token is refused")
	_, err = svc.Refresh(ctx, c.ID, tok.RefreshToken, "")
	require.ErrorContains(t, err, ErrCodeInvalidGrant, "and its refresh token issues nothing")
	_, err = pool.Exec(ctx, "UPDATE users SET disabled_at = NULL WHERE id = $1", u.ID)
	require.NoError(t, err)
	_, err = svc.Verify(ctx, tok.AccessToken)
	require.NoError(t, err, "refusing a disabled owner spent nothing")

	_, err = pool.Exec(ctx, "UPDATE oauth_grants SET created_at = $2 WHERE client_id = $1", c.ID, time.Now().Add(-MaxGrantAge-time.Hour))
	require.NoError(t, err)
	_, err = svc.Verify(ctx, tok.AccessToken)
	require.ErrorIs(t, err, ErrNotFound, "a grant past its maximum age authenticates nothing")
	_, err = svc.Refresh(ctx, c.ID, tok.RefreshToken, "")
	require.ErrorContains(t, err, ErrCodeInvalidGrant, "and is not refreshed")
	require.NoError(t, svc.Sweep(ctx))
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM oauth_grants WHERE client_id = $1", c.ID).Scan(&n))
	require.Zero(t, n, "the sweep deletes it")
}
