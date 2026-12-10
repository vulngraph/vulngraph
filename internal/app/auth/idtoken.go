package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// idTokenVerifier verifies OIDC ID tokens issued by one IdP for one client,
// against the keys the IdP publishes (discovery → jwks_uri). It is how the
// oauth2-proxy path proves identity: oauth2-proxy forwards the user's ID
// token (--set-authorization-header), and only the IdP can sign one.
type idTokenVerifier struct {
	// issuer is kept exactly as configured: iss is compared byte for byte
	// (OIDC Core 3.1.3.7), and some IdPs (Auth0) issue with a trailing slash.
	issuer          string
	audience        string
	allowUnverified bool  // OAUTH2_PROXY_OIDC_ALLOW_UNVERIFIED_EMAIL
	configErr       error // a bad issuer URL refuses every token
	client          *http.Client
	// httpsOnly refuses plain-http discovery and key-set URLs, loopback
	// included (workload tokens; see WorkloadVerifier). Without it the
	// ValidateOIDCIssuer rule applies. Either way it covers every URL fetched,
	// the discovery-named jwks_uri and each redirect hop included.
	httpsOnly bool

	keyCache
}

const (
	idTokenKeyTTL = time.Hour
	// idTokenKeyMaxAge is the oldest key set that may verify a token, however
	// many fetches have failed since: a key the IdP revoked must not outlive an
	// outage by more than this.
	idTokenKeyMaxAge     = 2 * time.Hour
	idTokenRefetchMinGap = time.Minute
	idTokenFetchTimeout  = 10 * time.Second
	// idTokenLeeway absorbs clock skew between the IdP and this host.
	idTokenLeeway = 30 * time.Second
)

// idTokenMethods is the signature algorithm allow-list for every JWT this
// package verifies from an IdP's published keys: asymmetric only, so neither
// none nor an HS* token signed with the public key is accepted.
var idTokenMethods = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}

// newIDTokenVerifier uses the internal client: the issuer is operator
// configuration, and may be an in-cluster IdP (Dex, Keycloak) that the
// SSRF-blocking client would refuse.
func newIDTokenVerifier(issuer, audience string, allowUnverified bool) *idTokenVerifier {
	v := &idTokenVerifier{
		issuer:          issuer,
		audience:        audience,
		allowUnverified: allowUnverified,
		configErr:       ValidateOIDCIssuer(issuer),
	}
	v.client = v.keyFetchClient(safenet.NewInternalEgress(idTokenFetchTimeout))
	return v
}

// keyFetchClient returns a copy of base whose redirects must also pass
// urlAllowed, on top of base's own redirect checks: an https discovery or key
// URL that redirects to plain http hands the keys to anyone on the path.
func (v *idTokenVerifier) keyFetchClient(base *http.Client) *http.Client {
	c := *base
	baseCheck := base.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := v.urlAllowed(req.URL.String()); err != nil {
			return fmt.Errorf("redirect: %w", err)
		}
		if baseCheck != nil {
			return baseCheck(req, via)
		}
		if len(via) >= 10 {
			return errors.New("redirect: stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

// urlAllowed applies the verifier's scheme rule to a URL it is about to fetch.
func (v *idTokenVerifier) urlAllowed(u string) error {
	if v.httpsOnly {
		if !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("%s is not https", u)
		}
		return nil
	}
	return ValidateOIDCIssuer(u)
}

// ValidateOIDCIssuer requires an https issuer URL; plain http is accepted only
// for a loopback host (tests, a local IdP). Keys fetched over plain http from
// anywhere else could be swapped by anyone on the path.
func ValidateOIDCIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("ValidateOIDCIssuer: %q is not an absolute URL", issuer)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("ValidateOIDCIssuer: %q must use https", issuer)
}

// idTokenClaims is the part of an ID token sign-in needs.
type idTokenClaims struct {
	Email         string     `json:"email"`
	EmailVerified *flexBool  `json:"email_verified"`
	Groups        stringList `json:"groups"`
	AZP           string     `json:"azp"`
	HostedDomain  string     `json:"hd"`
	jwt.RegisteredClaims
}

// idTokenAttrs is what a verified ID token asserts beyond the identity.
type idTokenAttrs struct {
	Groups []string
	// HostedDomain is Google's hd claim: the Workspace domain that manages the
	// account. Empty for a consumer account and for other IdPs.
	HostedDomain string
}

// stringList accepts a JSON array of strings or a single string: IdPs differ
// in how they serialise a one-element groups claim.
type stringList []string

func (s *stringList) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*s = stringList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("stringList: %w", err)
	}
	*s = many
	return nil
}

// Verify checks signature, issuer, audience, authorized party and expiry and
// returns the identity and attributes the token asserts.
//
// email_verified must be true, as in identityFromUserInfo: the first token
// sign-in binds an existing unbound account by its email, so an IdP that lets
// users set an unverified address (Azure AD "nOAuth") would otherwise hand
// over whichever account owns it. allowUnverified is the opt-out for IdPs
// that never send the claim.
func (v *idTokenVerifier) Verify(ctx context.Context, raw string) (OIDCIdentity, idTokenAttrs, error) {
	if v.configErr != nil {
		return OIDCIdentity{}, idTokenAttrs{}, fmt.Errorf("idtoken: %w", v.configErr)
	}
	if err := v.refreshKeys(ctx, false); err != nil {
		return OIDCIdentity{}, idTokenAttrs{}, fmt.Errorf("idtoken: key refresh: %w", err)
	}
	var claims idTokenClaims
	_, err := jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) { return v.key(ctx, t) },
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(idTokenLeeway),
		jwt.WithValidMethods(idTokenMethods),
	)
	if err != nil {
		return OIDCIdentity{}, idTokenAttrs{}, fmt.Errorf("idtoken: %w", err)
	}
	// OIDC Core 3.1.3.7: with several audiences azp must name this client, and
	// a present azp must match it — otherwise the token was issued to another
	// client that merely listed this one.
	if (len(claims.Audience) > 1 || claims.AZP != "") && claims.AZP != v.audience {
		return OIDCIdentity{}, idTokenAttrs{}, fmt.Errorf("idtoken: azp %q is not this client", claims.AZP)
	}
	if claims.Subject == "" || claims.Email == "" {
		return OIDCIdentity{}, idTokenAttrs{}, fmt.Errorf("idtoken: token lacks sub or email")
	}
	verified := claims.EmailVerified != nil && bool(*claims.EmailVerified)
	absentButAllowed := v.allowUnverified && claims.EmailVerified == nil
	if !verified && !absentButAllowed {
		return OIDCIdentity{}, idTokenAttrs{}, ErrEmailNotVerified
	}
	id := OIDCIdentity{Issuer: v.issuer, Subject: claims.Subject, Email: NormalizeEmail(claims.Email)}
	return id, idTokenAttrs{Groups: claims.Groups, HostedDomain: claims.HostedDomain}, nil
}

// jwkKey is a published verification key with the algorithm its JWK declares
// (empty when it declares none).
type jwkKey struct {
	pub any // *rsa.PublicKey | *ecdsa.PublicKey
	alg string
}

// accepts reports whether a token signed with method may be verified with k:
// the JWK's declared alg must equal the token's, and an EC key is only valid
// for the one ES algorithm its curve belongs to (ES256 with P-256, ES384 with
// P-384), whatever the JWK declares.
func (k jwkKey) accepts(method string) bool {
	if k.alg != "" && k.alg != method {
		return false
	}
	if ec, ok := k.pub.(*ecdsa.PublicKey); ok {
		switch ec.Curve {
		case elliptic.P256():
			return method == "ES256"
		case elliptic.P384():
			return method == "ES384"
		}
		return false
	}
	return true
}

// key returns the verification key for t from the issuer's published set.
func (v *idTokenVerifier) key(ctx context.Context, t *jwt.Token) (any, error) {
	k, err := v.verificationKey(ctx, t, v.fetchKeys)
	if err != nil {
		return nil, fmt.Errorf("idtoken: %w", err)
	}
	return k, nil
}

// refreshKeys keeps the issuer's key set cached (see keyCache.refresh).
func (v *idTokenVerifier) refreshKeys(ctx context.Context, unknownKid bool) error {
	return v.refresh(ctx, unknownKid, v.fetchKeys)
}

// fetchKeys reads the discovery document and then the key set it names.
func (v *idTokenVerifier) fetchKeys(ctx context.Context) (map[string]jwkKey, error) {
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	discoveryURL := strings.TrimSuffix(v.issuer, "/") + "/.well-known/openid-configuration"
	if err := v.getJSON(ctx, discoveryURL, &discovery); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	// Exact match, as for iss: OIDC Discovery 4.3.
	if discovery.Issuer != v.issuer || discovery.JWKSURI == "" {
		return nil, fmt.Errorf("discovery: issuer %q / jwks_uri %q does not match the configured issuer", discovery.Issuer, discovery.JWKSURI)
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := v.getJSON(ctx, discovery.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := make(map[string]jwkKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			if pub, err := jwkToRSA(k.N, k.E); err == nil {
				keys[k.Kid] = jwkKey{pub: pub, alg: k.Alg}
			}
		case "EC":
			if pub, err := jwkToECDSA(k.Crv, k.X, k.Y); err == nil {
				keys[k.Kid] = jwkKey{pub: pub, alg: k.Alg}
			}
		}
	}
	return keys, nil
}

func (v *idTokenVerifier) getJSON(ctx context.Context, url string, out any) error {
	if err := v.urlAllowed(url); err != nil {
		return fmt.Errorf("getJSON: %w", err)
	}
	return getKeyJSON(ctx, v.client, url, out)
}

func jwkToRSA(nB64, eB64 string) (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, fmt.Errorf("decode n: %w", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, fmt.Errorf("decode e: %w", err)
	}
	exp := new(big.Int).SetBytes(e)
	if !exp.IsInt64() || exp.Int64() < 3 || exp.Int64() > 1<<31-1 {
		return nil, fmt.Errorf("unsupported RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}, nil
}
