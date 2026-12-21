package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testIAPAudience = "/projects/1/global/backendServices/2"

// iapHandler returns a handler whose IAP validator trusts a local key, plus a
// function that signs an assertion for an email.
func iapHandler(t *testing.T, domains []string, allowAny bool) (*Handler, *fakeRepo, func(email string, edit ...func(*iapClaims)) string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	repo := newFakeRepo()
	h := NewHandler(NewService(repo)).WithIAP(testIAPAudience, domains, allowAny)
	h.iap.keys = map[string]jwkKey{"k": {pub: &priv.PublicKey}}
	h.iap.fetched = time.Now()
	sign := func(email string, edit ...func(*iapClaims)) string {
		claims := iapClaims{
			Email: email,
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    iapIssuer,
				Subject:   "accounts.google.com:" + email,
				Audience:  jwt.ClaimStrings{testIAPAudience},
				IssuedAt:  jwt.NewNumericDate(time.Now()),
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
		}
		for _, e := range edit {
			e(&claims)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		tok.Header["kid"] = "k"
		s, err := tok.SignedString(priv)
		require.NoError(t, err)
		return s
	}
	return h, repo, sign
}

func iapRequest(h *Handler, assertion string) (*httptest.ResponseRecorder, User) {
	var seen User
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Header.Set("X-Goog-IAP-JWT-Assertion", assertion)
	rec := httptest.NewRecorder()
	h.RequireAuth(probe(&seen))(rec, req)
	return rec, seen
}

// IAP used to provision ANY asserted email as admin, then every allowlisted
// one. Now only the first sign-in on an empty install is admin.
func TestIAP_DomainAllowlistAndRoles(t *testing.T) {
	h, repo, sign := iapHandler(t, []string{"corp.example"}, false)

	rec, seen := iapRequest(h, sign("alice@corp.example"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, RoleAdmin, seen.Role, "the first sign-in on an empty install bootstraps the admin")

	rec, seen = iapRequest(h, sign("bob@corp.example"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, RoleViewer, seen.Role, "an allowlisted domain alone no longer provisions admin")

	rec, _ = iapRequest(h, sign("eve@gmail.com"))
	require.Equal(t, http.StatusForbidden, rec.Code)
	_, err := repo.GetUserCredentialsByEmail(context.Background(), "eve@gmail.com")
	require.ErrorIs(t, err, ErrNotFound, "a refused identity is not provisioned")

	none, _, signNone := iapHandler(t, nil, false)
	rec, _ = iapRequest(none, signNone("alice@corp.example"))
	require.Equal(t, http.StatusForbidden, rec.Code, "an empty allowlist denies")

	anyH, _, signAny := iapHandler(t, nil, true)
	rec, seen = iapRequest(anyH, signAny("eve@gmail.com"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, RoleViewer, seen.Role, "allow-any provisions viewer")
}

// Google requires checking iss: the key set alone does not pin a token to IAP.
func TestIAP_RejectsWrongIssuerAndMissingSubject(t *testing.T) {
	h, repo, sign := iapHandler(t, []string{"corp.example"}, false)

	rec, _ := iapRequest(h, sign("alice@corp.example", func(c *iapClaims) { c.Issuer = "https://evil.example" }))
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	rec, _ = iapRequest(h, sign("alice@corp.example", func(c *iapClaims) { c.Subject = "" }))
	require.Equal(t, http.StatusUnauthorized, rec.Code, "an assertion without sub cannot be bound")
	require.Empty(t, repo.users)
}

// IAP sign-in binds (issuer, sub) like OIDC: a different IAP subject later
// asserting the same email (a recycled address) does not get the account.
func TestIAP_BindsIdentity(t *testing.T) {
	h, repo, sign := iapHandler(t, []string{"corp.example"}, false)

	rec, first := iapRequest(h, sign("alice@corp.example"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, iapIssuer, repo.users["alice@corp.example"].OIDCIssuer)
	require.Equal(t, "accounts.google.com:alice@corp.example", repo.users["alice@corp.example"].OIDCSubject)

	rec, _ = iapRequest(h, sign("alice@corp.example", func(c *iapClaims) { c.Subject = "accounts.google.com:other" }))
	require.Equal(t, http.StatusForbidden, rec.Code)

	rec, again := iapRequest(h, sign("Alice.Renamed@corp.example", func(c *iapClaims) {
		c.Subject = "accounts.google.com:alice@corp.example"
	}))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, first.ID, again.ID, "the bound subject keeps its account across an email change")
}

func TestPasswordLogin_DisabledBehindProxyUnlessBreakGlass(t *testing.T) {
	login := func(h *Handler) int {
		body := `{"email":"admin@example.com","password":"` + testPassword + `"}`
		rec := httptest.NewRecorder()
		h.Login(rec, httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body)))
		return rec.Code
	}
	providers := func(h *Handler) []string {
		rec := httptest.NewRecorder()
		h.Providers(rec, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
		var items []struct{ ID string }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
		var ids []string
		for _, i := range items {
			ids = append(ids, i.ID)
		}
		return ids
	}

	h, _ := newTestHandler(t)
	require.Equal(t, http.StatusOK, login(h))
	require.Contains(t, providers(h), "password")

	h, _ = newTestHandler(t)
	h.WithOAuth2Proxy(proxyCfg([]string{"example.com"}, false))
	require.Equal(t, http.StatusNotFound, login(h), "oauth2-proxy mode: no password door")
	require.NotContains(t, providers(h), "password")

	h, _ = newTestHandler(t)
	h.WithIAP(testIAPAudience, []string{"example.com"}, false)
	require.Equal(t, http.StatusNotFound, login(h), "IAP mode: no password door")

	h.WithPasswordBreakGlass(true)
	require.Equal(t, http.StatusOK, login(h), "explicit break-glass keeps it")
	require.Contains(t, providers(h), "password")
}

// With a proxy doing all sign-in no method is listed. The body must be `[]`:
// the login page reads an empty list as proxy-only, and `null` as nothing.
func TestProviders_ProxyOnlyIsEmptyListNotNull(t *testing.T) {
	h, _ := newTestHandler(t)
	h.WithOAuth2Proxy(proxyCfg([]string{"example.com"}, false))
	rec := httptest.NewRecorder()
	h.Providers(rec, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `[]`, rec.Body.String())
}

// fakeIAPKeys serves an IAP-style EC key set; body, when set, replaces it.
type fakeIAPKeys struct {
	srv  *httptest.Server
	hits atomic.Int32

	mu     sync.Mutex
	keys   map[string]*ecdsa.PrivateKey
	status int
	body   []byte
}

func newFakeIAPKeys(t *testing.T) *fakeIAPKeys {
	t.Helper()
	f := &fakeIAPKeys{keys: map[string]*ecdsa.PrivateKey{}, status: http.StatusOK}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.hits.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.status != http.StatusOK {
			w.WriteHeader(f.status)
			return
		}
		if f.body != nil {
			_, _ = w.Write(f.body)
			return
		}
		var keys []map[string]string
		for kid, k := range f.keys {
			keys = append(keys, map[string]string{
				"kid": kid, "kty": "EC", "alg": "ES256", "crv": "P-256",
				"x": base64.RawURLEncoding.EncodeToString(k.X.FillBytes(make([]byte, 32))),
				"y": base64.RawURLEncoding.EncodeToString(k.Y.FillBytes(make([]byte, 32))),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIAPKeys) publish(t *testing.T, kid string) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f.mu.Lock()
	f.keys[kid] = priv
	f.mu.Unlock()
	return priv
}

func (f *fakeIAPKeys) validator() *iapValidator {
	v := newIAPValidator(testIAPAudience)
	v.keySet = f.srv.URL
	v.client = f.srv.Client()
	return v
}

func signIAP(t *testing.T, priv *ecdsa.PrivateKey, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, iapClaims{
		Email: "alice@corp.example",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    iapIssuer,
			Subject:   "accounts.google.com:alice",
			Audience:  jwt.ClaimStrings{testIAPAudience},
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	})
	tok.Header["kid"] = kid
	s, err := tok.SignedString(priv)
	require.NoError(t, err)
	return s
}

// A failed or unusable key-set response must not replace the cached keys: the
// failure is reported once, then the not-yet-too-old keys keep verifying.
func TestIAP_BadKeySetResponseKeepsPreviousKeys(t *testing.T) {
	oversized, err := json.Marshal(map[string]any{"keys": []any{}, "pad": strings.Repeat("a", keyMaxBody)})
	require.NoError(t, err)
	cases := map[string]func(f *fakeIAPKeys){
		"500":            func(f *fakeIAPKeys) { f.status = http.StatusInternalServerError },
		"empty set":      func(f *fakeIAPKeys) { f.body = []byte(`{"keys":[]}`) },
		"oversized body": func(f *fakeIAPKeys) { f.body = oversized },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeIAPKeys(t)
			priv := f.publish(t, "k1")
			v := f.validator()
			ctx := context.Background()
			_, err := v.Validate(ctx, signIAP(t, priv, "k1"))
			require.NoError(t, err)

			f.mu.Lock()
			breakIt(f)
			f.mu.Unlock()
			v.mu.Lock()
			v.fetched = time.Now().Add(-idTokenKeyTTL - time.Minute)
			v.attempted = time.Now().Add(-2 * idTokenRefetchMinGap)
			v.mu.Unlock()

			_, err = v.Validate(ctx, signIAP(t, priv, "k1"))
			require.Error(t, err, "the failed refresh itself is reported")
			_, err = v.Validate(ctx, signIAP(t, priv, "k1"))
			require.NoError(t, err, "the previous keys still verify")
			require.EqualValues(t, 2, f.hits.Load())
		})
	}
}

// Google rotated its keys: an unknown kid refetches once and then verifies,
// and further unknown kids within the gap cause no fetch.
func TestIAP_UnknownKidRefetchesOnce(t *testing.T) {
	f := newFakeIAPKeys(t)
	old := f.publish(t, "old")
	v := f.validator()
	ctx := context.Background()
	_, err := v.Validate(ctx, signIAP(t, old, "old"))
	require.NoError(t, err)
	require.EqualValues(t, 1, f.hits.Load())

	rotated := f.publish(t, "new")
	v.mu.Lock()
	v.attempted = time.Now().Add(-2 * idTokenRefetchMinGap)
	v.mu.Unlock()
	_, err = v.Validate(ctx, signIAP(t, rotated, "new"))
	require.NoError(t, err, "the rotated key is fetched")
	require.EqualValues(t, 2, f.hits.Load(), "exactly one refetch")

	for range 5 {
		_, err = v.Validate(ctx, signIAP(t, rotated, "bogus"))
		require.ErrorContains(t, err, "unknown key id")
	}
	require.EqualValues(t, 2, f.hits.Load(), "unknown kids within the gap cause no fetch")
}

// With no keys and Google failing, concurrent sign-ins share one fetch
// instead of each going out.
func TestIAP_OutageCausesBoundedFetches(t *testing.T) {
	f := newFakeIAPKeys(t)
	priv := f.publish(t, "k1")
	f.status = http.StatusInternalServerError
	v := f.validator()
	tok := signIAP(t, priv, "k1")

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.Validate(context.Background(), tok)
			assert.Error(t, err)
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, f.hits.Load())
}

// The password provider carries one deployment-wide totp_possible flag; other
// providers do not carry it, and a lookup error shows the field.
func TestProviders_PasswordCarriesTOTPPossible(t *testing.T) {
	flag := func(h *Handler) *bool {
		rec := httptest.NewRecorder()
		h.Providers(rec, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
		var items []struct {
			ID           string `json:"id"`
			TOTPPossible *bool  `json:"totp_possible"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
		var got *bool
		for _, i := range items {
			if i.ID == "password" {
				got = i.TOTPPossible
			} else {
				require.Nil(t, i.TOTPPossible, "only the password item carries the flag")
			}
		}
		return got
	}

	h, _ := newTestHandler(t)
	got := flag(h)
	require.NotNil(t, got)
	require.False(t, *got, "no TOTP enrolled anywhere")

	h, _ = newTestHandler(t)
	_, err := h.svc.EnrollTOTP(context.Background(), "viewer@example.com")
	require.NoError(t, err)
	got = flag(h)
	require.NotNil(t, got)
	require.True(t, *got)

	h, _ = newTestHandler(t)
	h.svc.repo.(*fakeRepo).totpHintErr = errors.New("db down")
	got = flag(h)
	require.NotNil(t, got)
	require.True(t, *got, "a failed lookup must show the field")

	h, _ = newTestHandler(t)
	h.WithOAuth2Proxy(proxyCfg([]string{"example.com"}, false))
	require.Nil(t, flag(h), "no password item behind a proxy")
}
