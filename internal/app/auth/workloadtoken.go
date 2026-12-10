package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const (
	// workloadMaxIssuers bounds the per-issuer key caches. Only issuers an
	// admin registered are ever looked up, so the cap is a backstop.
	workloadMaxIssuers = 128
	// workloadMaxAge is the oldest iat a workload token may carry. A day, not
	// an hour: managed-identity endpoints hand out cached tokens that are
	// hours old, and exp already bounds how long a token stays usable.
	workloadMaxAge = 24 * time.Hour
	// workloadMaxRemaining is the longest remaining life a workload token may
	// have: a token valid for weeks is not a short-lived workload credential.
	workloadMaxRemaining = 24 * time.Hour
	// workloadMaxIssuerLen bounds a registered issuer URL.
	workloadMaxIssuerLen = 512
)

// WorkloadClaims is what a verified workload token asserts.
type WorkloadClaims struct {
	Issuer    string
	Subject   string
	IssuedAt  time.Time // zero when the token has no iat
	ExpiresAt time.Time
}

// WorkloadVerifier verifies OIDC JWTs a workload (a pod, a CI job, a cloud VM)
// presents as its own identity, for any issuer an admin registered. It reuses
// idTokenVerifier's discovery, key cache and rotation handling, one instance
// per issuer, but over an SSRF-blocking client and https only: the issuer URL
// is attacker-influenced configuration in the sense that anyone who can mint
// tokens for it chooses what the keys endpoint points at.
type WorkloadVerifier struct {
	client *http.Client
	now    func() time.Time

	mu       sync.Mutex
	byIssuer map[string]*idTokenVerifier
}

// NewWorkloadVerifier fetches discovery documents and key sets through
// safenet.New, refusing private addresses; each issuer's verifier also refuses
// any URL or redirect off https (idTokenVerifier.keyFetchClient).
func NewWorkloadVerifier() *WorkloadVerifier {
	return NewWorkloadVerifierWithClient(safenet.New(idTokenFetchTimeout))
}

// NewWorkloadVerifierWithClient is NewWorkloadVerifier over client. Tests use
// it to reach an in-process issuer; serve always uses NewWorkloadVerifier.
// The https-only rule applies whatever client is given.
func NewWorkloadVerifierWithClient(client *http.Client) *WorkloadVerifier {
	return &WorkloadVerifier{client: client, now: time.Now, byIssuer: map[string]*idTokenVerifier{}}
}

// ValidateWorkloadIssuer requires an absolute https issuer URL without
// credentials, query or fragment. The issuer is compared byte for byte with
// the token's iss, so it is stored exactly as given.
func ValidateWorkloadIssuer(issuer string) error {
	if issuer == "" || len(issuer) > workloadMaxIssuerLen || strings.TrimSpace(issuer) != issuer {
		return fmt.Errorf("ValidateWorkloadIssuer: issuer must be 1-%d characters without surrounding whitespace", workloadMaxIssuerLen)
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(issuer, "#") || strings.Contains(issuer, "?") {
		return fmt.Errorf("ValidateWorkloadIssuer: %q must be an https URL without credentials, query or fragment", issuer)
	}
	return nil
}

// Verify checks raw's signature against issuer's published keys and its iss,
// aud, exp, nbf and iat claims, and returns what it asserts. The algorithm is
// restricted to the asymmetric allow-list the OIDC sign-in path uses, so a
// token claiming none or HS* is refused before any key is consulted.
func (w *WorkloadVerifier) Verify(ctx context.Context, issuer, audience, raw string) (WorkloadClaims, error) {
	if audience == "" {
		return WorkloadClaims{}, errors.New("workload: audience is required")
	}
	v, err := w.verifierFor(issuer)
	if err != nil {
		return WorkloadClaims{}, err
	}
	if err := v.refreshKeys(ctx, false); err != nil {
		return WorkloadClaims{}, fmt.Errorf("workload: key refresh: %w", err)
	}
	var claims jwt.RegisteredClaims
	tok, err := jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) { return v.key(ctx, t) },
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(idTokenLeeway),
		jwt.WithTimeFunc(w.now),
		jwt.WithValidMethods(idTokenMethods),
	)
	if err != nil {
		return WorkloadClaims{}, fmt.Errorf("workload: %w", err)
	}
	if err := checkWorkloadTyp(tok.Header); err != nil {
		return WorkloadClaims{}, err
	}
	now := w.now()
	out := WorkloadClaims{Issuer: claims.Issuer, Subject: claims.Subject}
	if claims.ExpiresAt == nil || claims.Subject == "" {
		return WorkloadClaims{}, errors.New("workload: token lacks exp or sub")
	}
	out.ExpiresAt = claims.ExpiresAt.Time
	if out.ExpiresAt.Sub(now) > workloadMaxRemaining+idTokenLeeway {
		return WorkloadClaims{}, errors.New("workload: token is valid for too long")
	}
	if claims.IssuedAt != nil {
		out.IssuedAt = claims.IssuedAt.Time
		if now.Sub(out.IssuedAt) > workloadMaxAge+idTokenLeeway {
			return WorkloadClaims{}, errors.New("workload: token was issued too long ago")
		}
	}
	return out, nil
}

// checkWorkloadTyp refuses an explicitly typed token of another kind (RFC 8725
// section 3.11): an issuer may sign access tokens (at+jwt), logout tokens
// (logout+jwt) or others with the same keys, and none of them is an identity
// assertion. Kubernetes service-account tokens send no typ; GitHub Actions,
// GCP, Azure and AWS identity tokens send JWT; SPIFFE JWT-SVIDs may send
// JOSE, the other value RFC 7519 section 5.1 allows.
func checkWorkloadTyp(header map[string]any) error {
	v, present := header["typ"]
	if !present {
		return nil
	}
	if typ, ok := v.(string); ok && (strings.EqualFold(typ, "JWT") || strings.EqualFold(typ, "JOSE")) {
		return nil
	}
	return fmt.Errorf("workload: token typ %v is not an identity token", v)
}

func (w *WorkloadVerifier) verifierFor(issuer string) (*idTokenVerifier, error) {
	if err := ValidateWorkloadIssuer(issuer); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if v, ok := w.byIssuer[issuer]; ok {
		return v, nil
	}
	if len(w.byIssuer) >= workloadMaxIssuers {
		for k := range w.byIssuer {
			delete(w.byIssuer, k)
			break
		}
	}
	v := &idTokenVerifier{issuer: issuer, httpsOnly: true}
	v.client = v.keyFetchClient(w.client)
	w.byIssuer[issuer] = v
	return v, nil
}

// workloadMaxTokenLen bounds a workload token before it is parsed at all.
const workloadMaxTokenLen = 16 << 10

// WorkloadPeek is the unverified header of a workload token: enough to pick
// the registered identity it claims to be, never to trust it.
type WorkloadPeek struct {
	Issuer   string
	Subject  string
	Audience []string
}

// PeekWorkloadToken reads iss, sub and aud from raw WITHOUT verifying its
// signature. The result only selects which identity's keys to verify against;
// WorkloadVerifier.Verify then proves the token.
func PeekWorkloadToken(raw string) (WorkloadPeek, error) {
	if raw == "" || len(raw) > workloadMaxTokenLen || strings.Count(raw, ".") != 2 {
		return WorkloadPeek{}, errors.New("workload: not a JWT")
	}
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return WorkloadPeek{}, fmt.Errorf("workload: %w", err)
	}
	return WorkloadPeek{Issuer: claims.Issuer, Subject: claims.Subject, Audience: claims.Audience}, nil
}
