package mcpauth

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// fakeRepo is an in-memory Repo with the refusals the service depends on:
// a secret is spent once and only while unexpired and its grant is live, and
// a grant is revoked by its owner unless anyUser. Owner state and grant age
// live in SQL and are covered by the integration tests.
type fakeRepo struct {
	clients  map[string]Client
	requests map[string]AuthRequest
	grants   map[string]*fakeGrant
	secrets  map[string]*fakeSecret

	getClientErr  error
	spentGrantErr error
	listedAnyUser []bool
}

type fakeGrant struct {
	Grant
	revoked bool
}

type fakeSecret struct {
	grantID, kind, redirectURI, challenge string
	expires                               time.Time
	used                                  bool
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{clients: map[string]Client{}, requests: map[string]AuthRequest{}, grants: map[string]*fakeGrant{}, secrets: map[string]*fakeSecret{}}
}

func (f *fakeRepo) InsertClient(_ context.Context, c Client, maxClients int) (Client, error) {
	if len(f.clients) >= maxClients {
		return Client{}, ErrTooManyClients
	}
	c.CreatedAt = time.Now()
	f.clients[c.ID] = c
	return c, nil
}

func (f *fakeRepo) GetClient(_ context.Context, id string) (Client, error) {
	if f.getClientErr != nil {
		return Client{}, f.getClientErr
	}
	c, ok := f.clients[id]
	if !ok {
		return Client{}, ErrNotFound
	}
	return c, nil
}

func (f *fakeRepo) ListClients(_ context.Context, _ time.Time) ([]RegisteredClient, error) {
	out := []RegisteredClient{}
	for _, c := range f.clients {
		rc := RegisteredClient{Client: c}
		for _, g := range f.grants {
			if g.ClientID == c.ID && !g.revoked {
				rc.LiveGrants++
			}
		}
		out = append(out, rc)
	}
	return out, nil
}

func (f *fakeRepo) DeleteClient(_ context.Context, id string) (Client, error) {
	c, ok := f.clients[id]
	if !ok {
		return Client{}, ErrNotFound
	}
	delete(f.clients, id)
	for gid, g := range f.grants {
		if g.ClientID == id {
			f.dropSecrets(gid)
			delete(f.grants, gid)
		}
	}
	return c, nil
}

func (f *fakeRepo) InsertAuthRequest(_ context.Context, a AuthRequest, maxPending int, now time.Time) (AuthRequest, error) {
	n := 0
	for _, r := range f.requests {
		if r.ClientID == a.ClientID && r.ExpiresAt.After(now) {
			n++
		}
	}
	if n >= maxPending {
		return AuthRequest{}, ErrTooManyRequests
	}
	a.ID = uuid.NewString()
	f.requests[a.ID] = a
	return a, nil
}

func (f *fakeRepo) GetAuthRequest(_ context.Context, id string, now time.Time) (AuthRequest, error) {
	a, ok := f.requests[id]
	if !ok || !a.ExpiresAt.After(now) {
		return AuthRequest{}, ErrNotFound
	}
	a.ClientName = f.clients[a.ClientID].Name
	return a, nil
}

func (f *fakeRepo) TakeAuthRequest(ctx context.Context, id string, now time.Time) (AuthRequest, error) {
	a, err := f.GetAuthRequest(ctx, id, now)
	if err == nil {
		delete(f.requests, id)
	}
	return a, err
}

func (f *fakeRepo) InsertGrantWithCode(_ context.Context, g Grant, codeHash, redirectURI, challenge string, codeExpires time.Time) (Grant, error) {
	g.ID = uuid.NewString()
	f.grants[g.ID] = &fakeGrant{Grant: g}
	f.secrets[codeHash] = &fakeSecret{grantID: g.ID, kind: kindCode, redirectURI: redirectURI, challenge: challenge, expires: codeExpires}
	return g, nil
}

func (f *fakeRepo) InsertTokens(_ context.Context, grantID, accessHash string, accessExpires time.Time, refreshHash string, refreshExpires time.Time) error {
	f.secrets[accessHash] = &fakeSecret{grantID: grantID, kind: kindAccess, expires: accessExpires}
	f.secrets[refreshHash] = &fakeSecret{grantID: grantID, kind: kindRefresh, expires: refreshExpires}
	return nil
}

func (f *fakeRepo) SpendSecret(_ context.Context, hash, kind string, now time.Time) (spent, error) {
	s, ok := f.secrets[hash]
	if !ok || s.kind != kind || s.used || !s.expires.After(now) {
		return spent{}, ErrNotFound
	}
	g := f.grants[s.grantID]
	if g == nil || g.revoked {
		return spent{}, ErrNotFound
	}
	s.used = true
	return spent{GrantID: g.ID, ClientID: g.ClientID, RedirectURI: s.redirectURI, CodeChallenge: s.challenge, Resource: g.Resource, Role: g.Role}, nil
}

func (f *fakeRepo) SpentGrant(_ context.Context, hash, kind string) (string, error) {
	if f.spentGrantErr != nil {
		return "", f.spentGrantErr
	}
	s, ok := f.secrets[hash]
	if !ok || s.kind != kind || !s.used {
		return "", ErrNotFound
	}
	return s.grantID, nil
}

func (f *fakeRepo) VerifyAccessToken(_ context.Context, hash string, now time.Time) (VerifiedToken, error) {
	s, ok := f.secrets[hash]
	if !ok || s.kind != kindAccess || !s.expires.After(now) {
		return VerifiedToken{}, ErrNotFound
	}
	g := f.grants[s.grantID]
	if g == nil || g.revoked {
		return VerifiedToken{}, ErrNotFound
	}
	return VerifiedToken{Grant: g.Grant, ExpiresAt: s.expires}, nil
}

func (f *fakeRepo) Revoke(_ context.Context, id, userID string, anyUser bool, _ time.Time) (Grant, error) {
	g, ok := f.grants[id]
	if !ok || g.revoked || (!anyUser && g.UserID != userID) {
		return Grant{}, ErrNotFound
	}
	g.revoked = true
	f.dropSecrets(id)
	return g.Grant, nil
}

func (f *fakeRepo) ListGrants(_ context.Context, userID string, anyUser bool, _ time.Time) ([]Grant, error) {
	f.listedAnyUser = append(f.listedAnyUser, anyUser)
	out := []Grant{}
	for _, g := range f.grants {
		if !g.revoked && (anyUser || g.UserID == userID) {
			out = append(out, g.Grant)
		}
	}
	return out, nil
}

func (f *fakeRepo) Sweep(context.Context, time.Time) error { return nil }

func (f *fakeRepo) dropSecrets(grantID string) {
	for h, s := range f.secrets {
		if s.grantID == grantID {
			delete(f.secrets, h)
		}
	}
}

// fakeAudit records audit actions.
type fakeAudit struct{ actions []string }

func (a *fakeAudit) Record(_ context.Context, action, _, _ string, _ map[string]any) {
	a.actions = append(a.actions, action)
}
