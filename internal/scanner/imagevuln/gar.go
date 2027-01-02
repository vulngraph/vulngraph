package imagevuln

import (
	"context"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"golang.org/x/sync/singleflight"
)

// GARToken is an access token for one Google registry, valid until ExpiresAt.
type GARToken struct {
	AccessToken string
	ExpiresAt   time.Time
}

// GARTokenSource mints a registry access token for loginServer. An interface
// so this package never imports the GCP SDK or the connector domain.
type GARTokenSource interface {
	Token(ctx context.Context, loginServer string) (GARToken, error)
}

// garUser is the fixed user name a registry expects beside an access token.
const garUser = "oauth2accesstoken"

// garHost matches a public Google registry login server. Every other
// host resolves to authn.Anonymous so the multi-keychain moves on.
var garHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?-docker\.pkg\.dev|([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*gcr\.io)$`)

// GARKeychain resolves pull credentials for Google registry hosts. A
// token failure is returned, never downgraded to anonymous, for the reason
// ECRKeychain gives: the token error names what to fix.
type GARKeychain struct {
	Tokens GARTokenSource

	now   func() time.Time // nil = time.Now
	mu    sync.Mutex       // guards cache only; never held across a mint
	cache map[string]GARToken
	mint  singleflight.Group
}

// Resolve implements authn.Keychain.
func (k *GARKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	return k.ResolveContext(context.Background(), target)
}

// ResolveContext implements authn.ContextKeychain.
func (k *GARKeychain) ResolveContext(ctx context.Context, target authn.Resource) (authn.Authenticator, error) {
	host := target.RegistryStr()
	if !garHost.MatchString(host) || k.Tokens == nil {
		return authn.Anonymous, nil
	}
	tok, err := k.token(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("GARKeychain: %s: %w", host, err)
	}
	return authn.FromConfig(authn.AuthConfig{Username: garUser, Password: tok.AccessToken}), nil
}

func (k *GARKeychain) token(ctx context.Context, host string) (GARToken, error) {
	if tok, ok := k.cached(host); ok {
		return tok, nil
	}
	v, err, _ := k.mint.Do(host, func() (any, error) {
		if tok, ok := k.cached(host); ok {
			return tok, nil
		}
		mintCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ecrMintTimeout)
		defer cancel()
		tok, err := k.Tokens.Token(mintCtx, host)
		if err != nil {
			return GARToken{}, err
		}
		if tok.AccessToken == "" {
			return GARToken{}, fmt.Errorf("token: empty access token")
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.cache == nil {
			k.cache = map[string]GARToken{}
		}
		k.cache[host] = tok
		return tok, nil
	})
	if err != nil {
		return GARToken{}, fmt.Errorf("token: %w", err)
	}
	tok, _ := v.(GARToken)
	return tok, nil
}

func (k *GARKeychain) cached(host string) (GARToken, bool) {
	now := time.Now
	if k.now != nil {
		now = k.now
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	tok, ok := k.cache[host]
	return tok, ok && now().Add(ecrRefreshMargin).Before(tok.ExpiresAt)
}
