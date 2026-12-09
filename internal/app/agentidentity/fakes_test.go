package agentidentity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// memRepo is an in-memory Repository with the same visibility rules as
// PGRepo: a token authenticates only while unexpired, its identity enabled and
// its owner not disabled; deleting an identity drops its tokens.
type memRepo struct {
	identities    []Identity
	tokens        map[string]memToken // by hash
	disabledUsers map[string]bool
	ownerRole     map[string]string
	seq           int
	issueErr      error
}

type memToken struct {
	id, identityID string
	expiresAt      time.Time
}

func newMemRepo() *memRepo {
	return &memRepo{tokens: map[string]memToken{}, disabledUsers: map[string]bool{}, ownerRole: map[string]string{}}
}

func (r *memRepo) Create(_ context.Context, id Identity) (Identity, error) {
	for _, e := range r.identities {
		if e.Issuer == id.Issuer && e.Audience == id.Audience && e.Subject == id.Subject {
			return Identity{}, ErrDuplicate
		}
	}
	r.seq++
	id.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", r.seq)
	r.identities = append(r.identities, id)
	return id, nil
}

func (r *memRepo) List(context.Context) ([]Identity, error) { return slices.Clone(r.identities), nil }

func (r *memRepo) find(id string) int {
	return slices.IndexFunc(r.identities, func(i Identity) bool { return i.ID == id })
}

func (r *memRepo) SetEnabled(_ context.Context, id string, enabled bool) (Identity, error) {
	i := r.find(id)
	if i < 0 {
		return Identity{}, ErrNotFound
	}
	r.identities[i].Enabled = enabled
	if !enabled {
		r.identities[i].RevocationGeneration++
		for h, t := range r.tokens {
			if t.identityID == id {
				delete(r.tokens, h)
			}
		}
	}
	return r.identities[i], nil
}

func (r *memRepo) Delete(_ context.Context, id string) (Identity, error) {
	i := r.find(id)
	if i < 0 {
		return Identity{}, ErrNotFound
	}
	gone := r.identities[i]
	r.identities = slices.Delete(r.identities, i, i+1)
	for h, t := range r.tokens {
		if t.identityID == id {
			delete(r.tokens, h)
		}
	}
	return gone, nil
}

func (r *memRepo) Candidates(_ context.Context, issuer string) ([]Identity, error) {
	var out []Identity
	for _, i := range r.identities {
		if i.Issuer == issuer && i.Enabled && !r.disabledUsers[i.OwnerUserID] {
			out = append(out, i)
		}
	}
	return out, nil
}

func (r *memRepo) IssueToken(_ context.Context, identityID string, generation int64, hash string, now, expiresAt time.Time, maxActive int) (string, error) {
	if r.issueErr != nil {
		return "", r.issueErr
	}
	i := r.find(identityID)
	if i < 0 || !r.identities[i].Enabled || r.disabledUsers[r.identities[i].OwnerUserID] || r.identities[i].RevocationGeneration != generation {
		return "", ErrIdentityChanged
	}
	active := 0
	for h, t := range r.tokens {
		if t.identityID != identityID {
			continue
		}
		if !t.expiresAt.After(now) {
			delete(r.tokens, h)
			continue
		}
		active++
	}
	if active >= maxActive {
		return "", ErrTooManyTokens
	}
	r.seq++
	id := fmt.Sprintf("tok-%d", r.seq)
	r.tokens[hash] = memToken{id: id, identityID: identityID, expiresAt: expiresAt}
	return id, nil
}

func (r *memRepo) Verify(_ context.Context, hash string, now time.Time) (VerifiedToken, error) {
	t, ok := r.tokens[hash]
	if !ok || !t.expiresAt.After(now) {
		return VerifiedToken{}, ErrNotFound
	}
	i := r.find(t.identityID)
	if i < 0 || !r.identities[i].Enabled || r.disabledUsers[r.identities[i].OwnerUserID] {
		return VerifiedToken{}, ErrNotFound
	}
	owner := r.identities[i].OwnerUserID
	role := r.ownerRole[owner]
	if role == "" {
		role = "admin"
	}
	return VerifiedToken{TokenID: t.id, ExpiresAt: t.expiresAt, Identity: r.identities[i], OwnerEmail: owner + "@corp.example", OwnerRole: role}, nil
}

// fakeVerifier accepts a token only when ok returns nil.
type fakeVerifier struct {
	err    error
	during func()  // runs while the token is being verified, i.e. mid-exchange
	claims *Claims // nil: echo the requested issuer and the token's sub
	calls  int
}

func (f *fakeVerifier) Verify(_ context.Context, issuer, _, raw string) (Claims, error) {
	f.calls++
	if f.during != nil {
		f.during()
	}
	if f.err != nil {
		return Claims{}, f.err
	}
	if f.claims != nil {
		return *f.claims, nil
	}
	var p struct {
		Sub string `json:"sub"`
	}
	parts := strings.Split(raw, ".")
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(b, &p)
	return Claims{Issuer: issuer, Subject: p.Sub}, nil
}

var errBadSignature = errors.New("signature is invalid")

// unsignedJWT builds a token the service can peek at; its signature is junk, so
// only a verifier that ignores it (fakeVerifier) will accept it.
func unsignedJWT(iss, sub string, aud ...string) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." +
		enc(map[string]any{"iss": iss, "sub": sub, "aud": aud}) + ".c2ln"
}

type auditRow struct {
	action, targetID string
	details          map[string]any
}

type fakeAudit struct{ rows []auditRow }

func (f *fakeAudit) Record(_ context.Context, action, targetType, targetID string, details map[string]any) {
	if targetType != AuditTargetIdentity {
		panic("unexpected audit target type " + targetType)
	}
	f.rows = append(f.rows, auditRow{action, targetID, details})
}
