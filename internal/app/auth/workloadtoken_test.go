package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// testIssuer is an in-process OIDC issuer: discovery plus a JWKS holding one
// RSA and one EC key, over TLS so the verifier's https-only rule is exercised.
type testIssuer struct {
	srv    *httptest.Server
	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
	ec384  *ecdsa.PrivateKey

	discoveryIssuer string // "" = the server URL
	jwksURI         string // "" = the server's /jwks
	omitKeys        bool
	declaredAlg     map[string]string // kid -> alg the JWK declares
	down            atomic.Bool
	delay           time.Duration
	padBytes        int
	discoveryHits   atomic.Int32
	jwksHits        atomic.Int32
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	ti := &testIssuer{rsaKey: rsaKey, ecKey: ecKey, ec384: ec384}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		ti.discoveryHits.Add(1)
		time.Sleep(ti.delay)
		if ti.down.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		iss, uri := ti.discoveryIssuer, ti.jwksURI
		if iss == "" {
			iss = ti.srv.URL
		}
		if uri == "" {
			uri = ti.srv.URL + "/jwks"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "jwks_uri": uri})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		ti.jwksHits.Add(1)
		var sb strings.Builder
		sb.WriteString("{")
		if ti.padBytes > 0 {
			sb.WriteString(`"pad":"` + strings.Repeat("x", ti.padBytes) + `",`)
		}
		keys := []map[string]string{}
		if !ti.omitKeys {
			keys = []map[string]string{
				{"kty": "RSA", "kid": "rsa1", "use": "sig", "n": b64(ti.rsaKey.N.Bytes()), "e": "AQAB"},
				{"kty": "EC", "kid": "ec1", "use": "sig", "crv": "P-256", "x": b64(ti.ecKey.X.Bytes()), "y": b64(ti.ecKey.Y.Bytes())},
				{"kty": "EC", "kid": "ec384", "use": "sig", "crv": "P-384", "x": b64(ti.ec384.X.Bytes()), "y": b64(ti.ec384.Y.Bytes())},
			}
		}
		for _, k := range keys {
			if alg := ti.declaredAlg[k["kid"]]; alg != "" {
				k["alg"] = alg
			}
		}
		raw, _ := json.Marshal(keys)
		sb.WriteString(`"keys":` + string(raw) + "}")
		_, _ = w.Write([]byte(sb.String()))
	})
	ti.srv = httptest.NewTLSServer(mux)
	t.Cleanup(ti.srv.Close)
	return ti
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (ti *testIssuer) verifier() *WorkloadVerifier {
	return NewWorkloadVerifierWithClient(ti.srv.Client())
}

func (ti *testIssuer) claims(over map[string]any) jwt.MapClaims {
	now := time.Now()
	c := jwt.MapClaims{
		"iss": ti.srv.URL, "aud": "vulngraph", "sub": "agent-1",
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	}
	for k, v := range over {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	return c
}

func signToken(t *testing.T, m jwt.SigningMethod, key any, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(m, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	require.NoError(t, err)
	return s
}

func TestWorkloadVerifier_Verify(t *testing.T) {
	ti := newTestIssuer(t)
	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now()
	rs := func(over map[string]any) string {
		return signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(over))
	}

	cases := []struct {
		name    string
		token   func() string
		wantErr string
	}{
		{"RS256", func() string { return rs(nil) }, ""},
		{"ES256", func() string { return signToken(t, jwt.SigningMethodES256, ti.ecKey, "ec1", ti.claims(nil)) }, ""},
		{"ES384 (AWS outbound identity federation signs with it)", func() string {
			return signToken(t, jwt.SigningMethodES384, ti.ec384, "ec384", ti.claims(nil))
		}, ""},
		{"PS256", func() string { return signToken(t, jwt.SigningMethodPS256, ti.rsaKey, "rsa1", ti.claims(nil)) }, ""},
		{"audience list containing ours", func() string { return rs(map[string]any{"aud": []string{"other", "vulngraph"}}) }, ""},
		{"nbf slightly in the future is within leeway", func() string { return rs(map[string]any{"nbf": now.Add(10 * time.Second).Unix()}) }, ""},
		{"no iat is accepted", func() string { return rs(map[string]any{"iat": nil}) }, ""},
		{"wrong issuer", func() string { return rs(map[string]any{"iss": "https://evil.example"}) }, "invalid issuer"},
		{"wrong audience", func() string { return rs(map[string]any{"aud": "someone-else"}) }, "invalid audience"},
		{"no audience", func() string { return rs(map[string]any{"aud": nil}) }, "aud claim is required"},
		{"expired", func() string {
			return rs(map[string]any{"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix()})
		}, "token is expired"},
		{"no exp", func() string { return rs(map[string]any{"exp": nil}) }, "exp claim is required"},
		{"not yet valid", func() string { return rs(map[string]any{"nbf": now.Add(time.Hour).Unix()}) }, "not valid yet"},
		{"issued in the future", func() string {
			return rs(map[string]any{"iat": now.Add(time.Hour).Unix(), "exp": now.Add(2 * time.Hour).Unix()})
		}, "used before issued"},
		{"issued too long ago", func() string {
			return rs(map[string]any{"iat": now.Add(-25 * time.Hour).Unix(), "exp": now.Add(5 * time.Minute).Unix()})
		}, "issued too long ago"},
		{"valid for too long", func() string { return rs(map[string]any{"exp": now.Add(72 * time.Hour).Unix()}) }, "valid for too long"},
		{"no subject", func() string { return rs(map[string]any{"sub": nil}) }, "lacks exp or sub"},
		{"alg none", func() string {
			return signToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "rsa1", ti.claims(nil))
		}, "signing method none is invalid"},
		{"HS256 signed with the public key", func() string {
			return signToken(t, jwt.SigningMethodHS256, ti.rsaKey.N.Bytes(), "rsa1", ti.claims(nil))
		}, "signing method HS256 is invalid"},
		{"HS256 signed with the public key's JWK form", func() string {
			return signToken(t, jwt.SigningMethodHS256, []byte(b64(ti.rsaKey.N.Bytes())), "rsa1", ti.claims(nil))
		}, "signing method HS256 is invalid"},
		{"unknown kid", func() string { return signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "nope", ti.claims(nil)) }, "unknown key id"},
		{"no kid", func() string { return signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "", ti.claims(nil)) }, "unknown key id"},
		{"signed by another key under a known kid", func() string {
			return signToken(t, jwt.SigningMethodRS256, otherRSA, "rsa1", ti.claims(nil))
		}, "verification error"},
		{"RS256 token under the EC kid", func() string { return signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "ec1", ti.claims(nil)) }, "does not allow algorithm"},
		{"not a JWT", func() string { return "gph_notajwt" }, "malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph", tc.token())
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, ti.srv.URL, claims.Issuer)
			require.Equal(t, "agent-1", claims.Subject)
			require.WithinDuration(t, now.Add(10*time.Minute), claims.ExpiresAt, 5*time.Second)
		})
	}
}

func TestWorkloadVerifier_RefusesNonIDTokenTyp(t *testing.T) {
	ti := newTestIssuer(t)
	cases := []struct {
		typ  any // nil: no typ header
		want bool
	}{
		{nil, true}, {"JWT", true}, {"jwt", true}, {"JOSE", true},
		{"at+jwt", false}, {"logout+jwt", false}, {"application/at+jwt", false}, {"", false}, {42, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.typ), func(t *testing.T) {
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, ti.claims(nil))
			tok.Header["kid"] = "rsa1"
			delete(tok.Header, "typ")
			if tc.typ != nil {
				tok.Header["typ"] = tc.typ
			}
			raw, err := tok.SignedString(ti.rsaKey)
			require.NoError(t, err)
			_, err = ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph", raw)
			if tc.want {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "not an identity token")
		})
	}
}

func TestWorkloadVerifier_IssuerDocuments(t *testing.T) {
	t.Run("discovery issuer differs from the configured one", func(t *testing.T) {
		ti := newTestIssuer(t)
		ti.discoveryIssuer = "https://other.example"
		_, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph",
			signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil)))
		require.ErrorContains(t, err, "does not match the configured issuer")
	})
	t.Run("jwks_uri over plain http", func(t *testing.T) {
		ti := newTestIssuer(t)
		ti.jwksURI = "http://127.0.0.1:1/jwks"
		_, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph",
			signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil)))
		require.ErrorContains(t, err, "not https")
	})
	t.Run("jwks_uri redirecting to plain http", func(t *testing.T) {
		ti := newTestIssuer(t)
		redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:1/jwks", http.StatusFound)
		}))
		t.Cleanup(redirector.Close)
		ti.jwksURI = redirector.URL + "/jwks"
		_, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph",
			signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil)))
		require.ErrorContains(t, err, "redirect: http://127.0.0.1:1/jwks is not https")
	})
	t.Run("oversized key set", func(t *testing.T) {
		ti := newTestIssuer(t)
		ti.padBytes = 2 << 20
		_, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph",
			signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil)))
		require.Error(t, err)
	})
	t.Run("empty key set", func(t *testing.T) {
		ti := newTestIssuer(t)
		ti.omitKeys = true
		_, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "vulngraph",
			signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil)))
		require.ErrorContains(t, err, "no usable signing keys")
	})
	t.Run("plain http issuer is refused before any request", func(t *testing.T) {
		_, err := NewWorkloadVerifier().Verify(context.Background(), "http://issuer.example", "vulngraph", "a.b.c")
		require.ErrorContains(t, err, "https")
	})
	t.Run("empty audience is refused", func(t *testing.T) {
		ti := newTestIssuer(t)
		_, err := ti.verifier().Verify(context.Background(), ti.srv.URL, "", "a.b.c")
		require.Error(t, err)
	})
}

func TestWorkloadVerifier_CachesKeysAndBoundsRefetches(t *testing.T) {
	ti := newTestIssuer(t)
	v := ti.verifier()
	good := signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil))
	for range 3 {
		_, err := v.Verify(context.Background(), ti.srv.URL, "vulngraph", good)
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, ti.discoveryHits.Load(), "a fresh key set is not refetched")

	unknown := signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rotated", ti.claims(nil))
	for range 5 {
		_, err := v.Verify(context.Background(), ti.srv.URL, "vulngraph", unknown)
		require.Error(t, err)
	}
	require.LessOrEqual(t, ti.discoveryHits.Load(), int32(2), "an unknown kid triggers at most one refetch a minute")
}

func TestWorkloadVerifier_BoundsIssuerCaches(t *testing.T) {
	v := NewWorkloadVerifierWithClient(http.DefaultClient)
	for i := range workloadMaxIssuers + 20 {
		_, err := v.verifierFor("https://issuer" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + ".example/" + strings.Repeat("p", i))
		require.NoError(t, err)
	}
	require.LessOrEqual(t, len(v.byIssuer), workloadMaxIssuers)
}

func TestValidateWorkloadIssuer(t *testing.T) {
	cases := []struct {
		issuer string
		ok     bool
	}{
		{"https://token.actions.githubusercontent.com", true},
		{"https://login.microsoftonline.com/tenant/v2.0", true},
		{"https://issuer.example/", true},
		{"http://issuer.example", false},
		{"http://localhost:8080", false},
		{"https://", false},
		{"", false},
		{"issuer.example", false},
		{"https://user:pw@issuer.example", false},
		{"https://issuer.example?x=1", false},
		{"https://issuer.example#frag", false},
		{" https://issuer.example", false},
		{"https://issuer.example/" + strings.Repeat("a", workloadMaxIssuerLen), false},
	}
	for _, tc := range cases {
		t.Run(tc.issuer, func(t *testing.T) {
			err := ValidateWorkloadIssuer(tc.issuer)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestPeekWorkloadToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	raw := signToken(t, jwt.SigningMethodRS256, key, "k", jwt.MapClaims{"iss": "https://i.example", "sub": "s", "aud": []string{"a", "b"}})
	p, err := PeekWorkloadToken(raw)
	require.NoError(t, err)
	require.Equal(t, WorkloadPeek{Issuer: "https://i.example", Subject: "s", Audience: []string{"a", "b"}}, p)

	for _, bad := range []string{"", "gph_abc", "a.b", "a.b.c", strings.Repeat("a", workloadMaxTokenLen+1)} {
		_, err := PeekWorkloadToken(bad)
		require.Error(t, err, bad)
	}
}

// A failing issuer must not keep stale keys alive: past idTokenKeyMaxAge the
// cached set is refused however many retry cycles have passed.
func TestWorkloadVerifier_RefusesKeysOlderThanTheHardMaximum(t *testing.T) {
	ti := newTestIssuer(t)
	v := ti.verifier()
	tok := signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil))
	_, err := v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
	require.NoError(t, err)

	iv := v.byIssuer[ti.srv.URL]
	iv.mu.Lock()
	iv.fetched = time.Now().Add(-idTokenKeyMaxAge - time.Minute)
	iv.attempted = time.Now().Add(-2 * idTokenRefetchMinGap)
	iv.mu.Unlock()
	ti.down.Store(true)
	for i := range 3 {
		_, err = v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
		require.Error(t, err, "attempt %d: the stale key set must not verify while the issuer is down", i)
	}

	ti.down.Store(false)
	iv.mu.Lock()
	iv.attempted = time.Now().Add(-2 * idTokenRefetchMinGap)
	iv.mu.Unlock()
	_, err = v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
	require.NoError(t, err, "recovers once the issuer is back")
}

// Keys between the cache TTL and the hard maximum keep verifying while a
// refresh fails, so a short outage is not an outage of sign-in.
func TestWorkloadVerifier_ToleratesAShortIssuerOutage(t *testing.T) {
	ti := newTestIssuer(t)
	v := ti.verifier()
	tok := signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil))
	_, err := v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
	require.NoError(t, err)
	iv := v.byIssuer[ti.srv.URL]
	iv.mu.Lock()
	iv.fetched = time.Now().Add(-idTokenKeyTTL - time.Minute)
	iv.attempted = time.Now().Add(-2 * idTokenRefetchMinGap)
	iv.mu.Unlock()
	ti.down.Store(true)
	_, err = v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
	require.Error(t, err, "the failed refresh itself is reported")
	_, err = v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
	require.NoError(t, err, "within the gap the not-yet-too-old keys still verify")
}

// Concurrent callers share one fetch instead of each recording an attempt.
func TestWorkloadVerifier_CoalescesConcurrentFetches(t *testing.T) {
	ti := newTestIssuer(t)
	ti.delay = 100 * time.Millisecond
	v := ti.verifier()
	tok := signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil))
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.Verify(context.Background(), ti.srv.URL, "vulngraph", tok)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, ti.discoveryHits.Load())
	require.EqualValues(t, 1, ti.jwksHits.Load())

	unknown := signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "unknown", ti.claims(nil))
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = v.Verify(context.Background(), ti.srv.URL, "vulngraph", unknown)
		}()
	}
	wg.Wait()
	require.LessOrEqual(t, ti.discoveryHits.Load(), int32(2), "unknown-kid storms cause at most one refetch")
}

// The JWK's declared alg binds the key, and an EC key serves only the ES
// algorithm of its curve.
func TestWorkloadVerifier_HonoursTheJWKsAlgorithm(t *testing.T) {
	ti := newTestIssuer(t)
	ti.declaredAlg = map[string]string{"rsa1": "RS256", "ec384": "ES256"}
	v := ti.verifier()
	ctx := context.Background()

	_, err := v.Verify(ctx, ti.srv.URL, "vulngraph", signToken(t, jwt.SigningMethodRS256, ti.rsaKey, "rsa1", ti.claims(nil)))
	require.NoError(t, err)
	_, err = v.Verify(ctx, ti.srv.URL, "vulngraph", signToken(t, jwt.SigningMethodPS256, ti.rsaKey, "rsa1", ti.claims(nil)))
	require.ErrorContains(t, err, "does not allow algorithm PS256", "the JWK declares RS256")
	_, err = v.Verify(ctx, ti.srv.URL, "vulngraph", signToken(t, jwt.SigningMethodES384, ti.ec384, "ec384", ti.claims(nil)))
	require.ErrorContains(t, err, "does not allow algorithm ES384", "the JWK declares ES256 for a P-384 key")
}

func TestJWKKeyAccepts_ECCurveMustMatchTheAlgorithm(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.True(t, jwkKey{pub: &p256.PublicKey}.accepts("ES256"))
	require.False(t, jwkKey{pub: &p256.PublicKey}.accepts("ES384"))
	require.True(t, jwkKey{pub: &p384.PublicKey}.accepts("ES384"))
	require.False(t, jwkKey{pub: &p384.PublicKey}.accepts("ES256"))
	require.False(t, jwkKey{pub: &p384.PublicKey, alg: "ES256"}.accepts("ES384"))
}
