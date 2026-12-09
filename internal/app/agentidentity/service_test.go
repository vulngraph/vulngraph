package agentidentity

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testIssuer   = "https://issuer.example"
	testAudience = "vulngraph"
	testSubject  = "system:serviceaccount:agents:triage"
)

type fixture struct {
	svc      *Service
	repo     *memRepo
	verifier *fakeVerifier
	audit    *fakeAudit
	now      time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{repo: newMemRepo(), verifier: &fakeVerifier{}, audit: &fakeAudit{}, now: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)}
	f.svc = NewService(f.repo, f.verifier).WithFederation(true).WithAudit(f.audit)
	f.svc.now = func() time.Time { return f.now }
	return f
}

func (f *fixture) register(t *testing.T, mutate func(*NewIdentity)) Identity {
	t.Helper()
	in := NewIdentity{Name: "triage", Issuer: testIssuer, Audience: testAudience, Subject: testSubject, Scope: ScopeRead, OwnerUserID: "owner-1"}
	if mutate != nil {
		mutate(&in)
	}
	id, err := f.svc.Create(context.Background(), in)
	require.NoError(t, err)
	return id
}

func TestCreate_Validation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*NewIdentity)
		want   error
	}{
		{"valid", func(*NewIdentity) {}, nil},
		{"http issuer", func(in *NewIdentity) { in.Issuer = "http://issuer.example" }, ErrInvalidIssuer},
		{"loopback http issuer", func(in *NewIdentity) { in.Issuer = "http://127.0.0.1:8080" }, ErrInvalidIssuer},
		{"issuer with a query", func(in *NewIdentity) { in.Issuer = "https://issuer.example?a=b" }, ErrInvalidIssuer},
		{"issuer with credentials", func(in *NewIdentity) { in.Issuer = "https://u:p@issuer.example" }, ErrInvalidIssuer},
		{"empty issuer", func(in *NewIdentity) { in.Issuer = "" }, ErrInvalidIssuer},
		{"empty audience", func(in *NewIdentity) { in.Audience = "" }, ErrInvalidAudience},
		{"audience with whitespace", func(in *NewIdentity) { in.Audience = " vulngraph" }, ErrInvalidAudience},
		{"empty subject", func(in *NewIdentity) { in.Subject = "" }, ErrInvalidSubject},
		{"wildcard subject", func(in *NewIdentity) { in.Subject = "repo:org/*" }, ErrInvalidSubject},
		{"overlong subject", func(in *NewIdentity) { in.Subject = strings.Repeat("s", 513) }, ErrInvalidSubject},
		{"empty name", func(in *NewIdentity) { in.Name = "" }, ErrNameRequired},
		{"overlong name", func(in *NewIdentity) { in.Name = strings.Repeat("n", 101) }, ErrNameRequired},
		{"inventory scope", func(in *NewIdentity) { in.Scope = "inventory" }, ErrInvalidScope},
		{"runtime_events scope", func(in *NewIdentity) { in.Scope = "runtime_events" }, ErrInvalidScope},
		{"empty scope", func(in *NewIdentity) { in.Scope = "" }, ErrInvalidScope},
		{"admin scope", func(in *NewIdentity) { in.Scope = ScopeAdmin }, nil},
		{"ttl below the minimum", func(in *NewIdentity) { in.MaxTTLSeconds = 59 }, ErrInvalidTTL},
		{"ttl above the maximum", func(in *NewIdentity) { in.MaxTTLSeconds = 3601 }, ErrInvalidTTL},
		{"negative ttl", func(in *NewIdentity) { in.MaxTTLSeconds = -1 }, ErrInvalidTTL},
		{"ttl at the maximum", func(in *NewIdentity) { in.MaxTTLSeconds = 3600 }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			in := NewIdentity{Name: "triage", Issuer: testIssuer, Audience: testAudience, Subject: testSubject, Scope: ScopeRead, OwnerUserID: "o"}
			tc.mutate(&in)
			id, err := f.svc.Create(context.Background(), in)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.Empty(t, f.repo.identities)
				require.Empty(t, f.audit.rows, "a refused create writes no audit row")
				return
			}
			require.NoError(t, err)
			require.True(t, id.Enabled)
			require.Equal(t, "o", id.OwnerUserID)
		})
	}
}

func TestCreate_DefaultsTTLAndRefusesDuplicatesAndAFederationThatIsOff(t *testing.T) {
	f := newFixture(t)
	id := f.register(t, nil)
	require.Equal(t, DefaultMaxTTLSeconds, id.MaxTTLSeconds)

	_, err := f.svc.Create(context.Background(), NewIdentity{
		Name: "again", Issuer: testIssuer, Audience: testAudience, Subject: testSubject, Scope: ScopeRead, OwnerUserID: "o"})
	require.ErrorIs(t, err, ErrDuplicate)

	f.register(t, func(in *NewIdentity) { in.Audience = "another-audience" })

	off := NewService(f.repo, f.verifier)
	_, err = off.Create(context.Background(), NewIdentity{
		Name: "x", Issuer: testIssuer, Audience: "z", Subject: "s", Scope: ScopeRead, OwnerUserID: "o"})
	require.ErrorIs(t, err, ErrFederationDisabled)
}

func TestIdentityChanges_AreAudited(t *testing.T) {
	f := newFixture(t)
	id := f.register(t, nil)
	_, err := f.svc.SetEnabled(context.Background(), id.ID, false)
	require.NoError(t, err)
	_, err = f.svc.SetEnabled(context.Background(), id.ID, true)
	require.NoError(t, err)
	require.NoError(t, f.svc.Delete(context.Background(), id.ID))
	require.ErrorIs(t, f.svc.Delete(context.Background(), id.ID), ErrNotFound)

	var actions []string
	for _, r := range f.audit.rows {
		actions = append(actions, r.action)
		require.Equal(t, id.ID, r.targetID)
	}
	require.Equal(t, []string{AuditActionCreate, AuditActionDisable, AuditActionEnable, AuditActionDelete}, actions)
	require.Equal(t, testIssuer, f.audit.rows[0].details["issuer"])
	require.Equal(t, testSubject, f.audit.rows[0].details["subject"])
}

func TestExchange_Refusals(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(f *fixture, id Identity)
		token      string
		reason     string // logged class; audited only when an identity matched
		wantAudit  bool
		wantVerify bool
	}{
		{"unknown issuer", nil, unsignedJWT("https://other.example", testSubject, testAudience), ReasonUnknownIdentity, false, false},
		{"wrong subject", nil, unsignedJWT(testIssuer, "system:serviceaccount:agents:other", testAudience), ReasonUnknownIdentity, false, false},
		{"wrong audience", nil, unsignedJWT(testIssuer, testSubject, "someone-else"), ReasonUnknownIdentity, false, false},
		{"no audience", nil, unsignedJWT(testIssuer, testSubject), ReasonUnknownIdentity, false, false},
		{"subject prefix is not a match", nil, unsignedJWT(testIssuer, testSubject+":extra", testAudience), ReasonUnknownIdentity, false, false},
		{"disabled identity", func(f *fixture, id Identity) { _, _ = f.repo.SetEnabled(context.Background(), id.ID, false) },
			unsignedJWT(testIssuer, testSubject, testAudience), ReasonUnknownIdentity, false, false},
		{"disabled owner", func(f *fixture, id Identity) { f.repo.disabledUsers[id.OwnerUserID] = true },
			unsignedJWT(testIssuer, testSubject, testAudience), ReasonUnknownIdentity, false, false},
		{"not a JWT", nil, "gph_" + strings.Repeat("a", 64), ReasonMalformed, false, false},
		{"empty token", nil, "", ReasonMalformed, false, false},
		{"signature rejected", func(f *fixture, _ Identity) { f.verifier.err = errBadSignature },
			unsignedJWT(testIssuer, testSubject, testAudience), ReasonVerification, true, true},
		{"verified claims differ from the registration", func(f *fixture, _ Identity) {
			f.verifier.claims = &Claims{Issuer: testIssuer, Subject: "system:serviceaccount:agents:other"}
		}, unsignedJWT(testIssuer, testSubject, testAudience), ReasonClaimMismatch, true, true},
		{"verified issuer differs from the registration", func(f *fixture, _ Identity) {
			f.verifier.claims = &Claims{Issuer: "https://other.example", Subject: testSubject}
		}, unsignedJWT(testIssuer, testSubject, testAudience), ReasonClaimMismatch, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.register(t, nil)
			f.audit.rows = nil
			if tc.setup != nil {
				tc.setup(f, id)
			}
			_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: tc.token})
			require.ErrorIs(t, err, ErrExchangeRefused)
			require.Empty(t, f.repo.tokens, "no token is minted")
			require.Equal(t, tc.wantVerify, f.verifier.calls > 0, "the signature is verified only for a registered identity")
			if !tc.wantAudit {
				require.Empty(t, f.audit.rows, "an unauthenticated caller cannot write audit rows")
				return
			}
			require.Len(t, f.audit.rows, 1)
			require.Equal(t, AuditActionExchangeFailed, f.audit.rows[0].action)
			require.Equal(t, id.ID, f.audit.rows[0].targetID)
			require.Equal(t, tc.reason, f.audit.rows[0].details["reason"])
			require.NotContains(t, f.audit.rows[0].details, "subject_token")
		})
	}
}

func TestExchange_AmbiguousIdentityIsRefused(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	f.register(t, func(in *NewIdentity) { in.Audience = "second" })
	_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience, "second")})
	require.ErrorIs(t, err, ErrExchangeRefused)
	require.Zero(t, f.verifier.calls)

	_, err = f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, "second")})
	require.NoError(t, err, "a token for one audience matches one identity")
}

func TestExchange_FederationOff(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	f.svc.WithFederation(false)
	_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience)})
	require.ErrorIs(t, err, ErrFederationDisabled)
	require.Zero(t, f.verifier.calls)
}

func TestExchange_TTL(t *testing.T) {
	cases := []struct {
		name      string
		maxTTL    int
		requested int
		want      int
	}{
		{"no request takes the identity maximum", 0, 0, 900},
		{"a smaller request is honoured", 0, 120, 120},
		{"a larger request is clamped to the maximum", 0, 3600, 900},
		{"a custom maximum", 1800, 0, 1800},
		{"the hard maximum", 3600, 99999, 3600},
		{"the minimum", 60, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.register(t, func(in *NewIdentity) { in.MaxTTLSeconds = tc.maxTTL })
			ex, err := f.svc.Exchange(context.Background(), ExchangeRequest{
				SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience), RequestedTTLSeconds: tc.requested})
			require.NoError(t, err)
			require.Equal(t, tc.want, ex.ExpiresIn)
			require.Equal(t, f.now.Add(time.Duration(tc.want)*time.Second), ex.ExpiresAt)
		})
	}
}

func TestExchange_MintsAnOpaqueTokenAndStoresOnlyItsHash(t *testing.T) {
	f := newFixture(t)
	id := f.register(t, nil)
	ex, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience)})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(ex.AccessToken, "gpa_"))
	require.Len(t, ex.AccessToken, 4+64)
	require.Len(t, f.repo.tokens, 1)
	for hash := range f.repo.tokens {
		require.NotContains(t, hash, ex.AccessToken)
		require.Equal(t, hashToken(ex.AccessToken), hash)
	}

	other, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience)})
	require.NoError(t, err)
	require.NotEqual(t, ex.AccessToken, other.AccessToken)

	last := f.audit.rows[len(f.audit.rows)-1]
	require.Equal(t, AuditActionExchange, last.action)
	require.Equal(t, id.ID, last.targetID)
	require.Equal(t, testIssuer, last.details["issuer"])
	require.Equal(t, testSubject, last.details["subject"])
	require.Contains(t, last.details, "expires_at")
	for _, r := range f.audit.rows {
		for _, v := range r.details {
			require.NotEqual(t, ex.AccessToken, v)
			require.NotEqual(t, other.AccessToken, v)
		}
	}
}

func TestExchange_CapsActiveTokensPerIdentityAndReclaimsExpiredOnes(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	tok := unsignedJWT(testIssuer, testSubject, testAudience)
	for range MaxActiveTokens {
		_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: tok})
		require.NoError(t, err)
	}
	_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: tok})
	require.ErrorIs(t, err, ErrTooManyTokens)

	f.now = f.now.Add(time.Hour)
	_, err = f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: tok})
	require.NoError(t, err)
	require.Len(t, f.repo.tokens, 1, "expired rows are deleted on the next exchange")
}

func TestVerify(t *testing.T) {
	exchange := func(f *fixture) string {
		ex, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience)})
		require.NoError(t, err)
		return ex.AccessToken
	}
	t.Run("a live token resolves to its identity and owner", func(t *testing.T) {
		f := newFixture(t)
		id := f.register(t, func(in *NewIdentity) { in.Scope = ScopeWrite })
		tok, err := f.svc.Verify(context.Background(), exchange(f))
		require.NoError(t, err)
		require.Equal(t, id.ID, tok.Identity.ID)
		require.Equal(t, ScopeWrite, tok.Identity.Scope)
		require.Equal(t, "owner-1@corp.example", tok.OwnerEmail)
	})
	t.Run("an owner's current role is reported", func(t *testing.T) {
		f := newFixture(t)
		f.register(t, func(in *NewIdentity) { in.Scope = ScopeAdmin })
		f.repo.ownerRole["owner-1"] = "viewer"
		tok, err := f.svc.Verify(context.Background(), exchange(f))
		require.NoError(t, err)
		require.Equal(t, "viewer", tok.OwnerRole)
	})
	refused := map[string]func(f *fixture, id Identity, token string) string{
		"expired": func(f *fixture, _ Identity, tok string) string { f.now = f.now.Add(time.Hour); return tok },
		"identity disabled": func(f *fixture, id Identity, tok string) string {
			_, _ = f.svc.SetEnabled(context.Background(), id.ID, false)
			return tok
		},
		"identity deleted": func(f *fixture, id Identity, tok string) string {
			_ = f.svc.Delete(context.Background(), id.ID)
			return tok
		},
		"owner disabled": func(f *fixture, id Identity, tok string) string {
			f.repo.disabledUsers[id.OwnerUserID] = true
			return tok
		},
		"federation off":  func(f *fixture, _ Identity, tok string) string { f.svc.WithFederation(false); return tok },
		"unknown token":   func(_ *fixture, _ Identity, _ string) string { return "gpa_" + strings.Repeat("0", 64) },
		"a gph_ key":      func(_ *fixture, _ Identity, _ string) string { return "gph_" + strings.Repeat("0", 64) },
		"too short":       func(_ *fixture, _ Identity, _ string) string { return "gpa_" },
		"empty":           func(_ *fixture, _ Identity, _ string) string { return "" },
		"the stored hash": func(f *fixture, _ Identity, tok string) string { return hashToken(tok) },
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			id := f.register(t, nil)
			token := mutate(f, id, exchange(f))
			_, err := f.svc.Verify(context.Background(), token)
			require.ErrorIs(t, err, ErrNotFound)
		})
	}
	t.Run("re-enabling does not revive a token issued before", func(t *testing.T) {
		f := newFixture(t)
		id := f.register(t, nil)
		token := exchange(f)
		_, _ = f.svc.SetEnabled(context.Background(), id.ID, false)
		_, err := f.svc.Verify(context.Background(), token)
		require.ErrorIs(t, err, ErrNotFound)
		_, _ = f.svc.SetEnabled(context.Background(), id.ID, true)
		_, err = f.svc.Verify(context.Background(), token)
		require.ErrorIs(t, err, ErrNotFound)
	})
}

// A disable and re-enable between choosing the identity and issuing must not
// let the exchange through: the generation moved.
func TestExchange_RefusedWhenTheIdentityWasDisabledAndReenabledMidExchange(t *testing.T) {
	f := newFixture(t)
	id := f.register(t, nil)
	f.audit.rows = nil
	f.verifier.during = func() {
		_, _ = f.svc.SetEnabled(context.Background(), id.ID, false)
		_, _ = f.svc.SetEnabled(context.Background(), id.ID, true)
	}
	_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience)})
	require.ErrorIs(t, err, ErrExchangeRefused)
	require.Empty(t, f.repo.tokens)
	last := f.audit.rows[len(f.audit.rows)-1]
	require.Equal(t, AuditActionExchangeFailed, last.action)
	require.Equal(t, ReasonIdentityChanged, last.details["reason"])
}

func TestExchange_RefusedWhenTheOwnerIsDisabledMidExchange(t *testing.T) {
	f := newFixture(t)
	id := f.register(t, nil)
	f.verifier.during = func() { f.repo.disabledUsers[id.OwnerUserID] = true }
	_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, testAudience)})
	require.ErrorIs(t, err, ErrExchangeRefused)
	require.Empty(t, f.repo.tokens)
}

// Anyone who knows an identity's claims can send it bad-signature tokens; the
// rows they cause are bounded, and the suppressed count is not lost.
func TestExchange_FailureAuditRowsAreBoundedPerIdentity(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	other := f.register(t, func(in *NewIdentity) { in.Audience = "other" })
	f.audit.rows = nil
	f.verifier.err = errBadSignature
	tok := unsignedJWT(testIssuer, testSubject, testAudience)
	for range 25 {
		_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: tok})
		require.ErrorIs(t, err, ErrExchangeRefused)
	}
	require.Len(t, f.audit.rows, failureAuditsPerWindow, "the rest are counted, not written")

	_, err := f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: unsignedJWT(testIssuer, testSubject, "other")})
	require.ErrorIs(t, err, ErrExchangeRefused)
	require.Equal(t, other.ID, f.audit.rows[len(f.audit.rows)-1].targetID, "another identity has its own budget")

	f.now = f.now.Add(failureAuditWindow)
	_, err = f.svc.Exchange(context.Background(), ExchangeRequest{SubjectToken: tok})
	require.ErrorIs(t, err, ErrExchangeRefused)
	last := f.audit.rows[len(f.audit.rows)-1]
	require.Equal(t, 15, last.details["suppressed_failures"], "the next audited row carries the suppressed count")
}

func TestFailureThrottle_IsBounded(t *testing.T) {
	th := newFailureThrottle()
	now := time.Now()
	for i := range maxThrottleEntries * 2 {
		th.admit(strings.Repeat("x", i%7)+string(rune(i)), now)
	}
	require.LessOrEqual(t, len(th.entries), maxThrottleEntries)
}
