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

// ACRToken is a refresh token for one Azure Container Registry, valid until
// ExpiresAt (about three hours).
type ACRToken struct {
	RefreshToken string
	ExpiresAt    time.Time
}

// ACRTokenSource mints a registry refresh token for loginServer. An interface
// so this package never imports the Azure SDK or the connector domain.
type ACRTokenSource interface {
	Token(ctx context.Context, loginServer string) (ACRToken, error)
}

// acrNullUser is the fixed user name a registry expects beside an identity
// token.
const acrNullUser = "00000000-0000-0000-0000-000000000000"

// acrHost matches a public Azure Container Registry login server. Every other
// host resolves to authn.Anonymous so the multi-keychain moves on.
var acrHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.azurecr\.(io|us|cn)$`)

// ACRKeychain resolves pull credentials for Azure Container Registry hosts. A
// token failure is returned, never downgraded to anonymous, for the reason
// ECRKeychain gives: the token error names what to fix.
type ACRKeychain struct {
	Tokens ACRTokenSource

	now   func() time.Time // nil = time.Now
	mu    sync.Mutex       // guards cache only; never held across a mint
	cache map[string]ACRToken
	mint  singleflight.Group
}

// Resolve implements authn.Keychain.
func (k *ACRKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	return k.ResolveContext(context.Background(), target)
}

// ResolveContext implements authn.ContextKeychain.
func (k *ACRKeychain) ResolveContext(ctx context.Context, target authn.Resource) (authn.Authenticator, error) {
	host := target.RegistryStr()
	if !acrHost.MatchString(host) || k.Tokens == nil {
		return authn.Anonymous, nil
	}
	tok, err := k.token(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("ACRKeychain: %s: %w", host, err)
	}
	return authn.FromConfig(authn.AuthConfig{Username: acrNullUser, IdentityToken: tok.RefreshToken}), nil
}

func (k *ACRKeychain) token(ctx context.Context, host string) (ACRToken, error) {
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
			return ACRToken{}, err
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.cache == nil {
			k.cache = map[string]ACRToken{}
		}
		k.cache[host] = tok
		return tok, nil
	})
	if err != nil {
		return ACRToken{}, fmt.Errorf("token: %w", err)
	}
	tok, _ := v.(ACRToken)
	return tok, nil
}

func (k *ACRKeychain) cached(host string) (ACRToken, bool) {
	now := time.Now
	if k.now != nil {
		now = k.now
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	tok, ok := k.cache[host]
	return tok, ok && now().Add(ecrRefreshMargin).Before(tok.ExpiresAt)
}
