package imagevuln

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeACRTokens struct {
	calls atomic.Int32
	tok   ACRToken
	err   error
}

func (f *fakeACRTokens) Token(context.Context, string) (ACRToken, error) {
	f.calls.Add(1)
	return f.tok, f.err
}

func registryOf(t *testing.T, ref string) authn.Resource {
	t.Helper()
	r, err := name.ParseReference(ref)
	require.NoError(t, err)
	return r.Context().Registry
}

func TestACRKeychain_ResolvesACRHostsOnly(t *testing.T) {
	src := &fakeACRTokens{tok: ACRToken{RefreshToken: "refresh", ExpiresAt: time.Now().Add(3 * time.Hour)}}
	k := &ACRKeychain{Tokens: src}

	auth, err := k.Resolve(registryOf(t, "contoso.azurecr.io/team/app:v1"))
	require.NoError(t, err)
	cfg, err := auth.Authorization()
	require.NoError(t, err)
	assert.Equal(t, acrNullUser, cfg.Username)
	assert.Equal(t, "refresh", cfg.IdentityToken)

	for _, host := range []string{"docker.io/library/nginx", "gcr.io/p/i", "123456789012.dkr.ecr.eu-west-1.amazonaws.com/r", "contoso.azurecr.io.evil.com/x"} {
		auth, err := k.Resolve(registryOf(t, host+":1"))
		require.NoError(t, err, host)
		assert.Equal(t, authn.Anonymous, auth, host)
	}
	assert.EqualValues(t, 1, src.calls.Load())
}

func TestACRKeychain_CachesUntilNearExpiry(t *testing.T) {
	now := time.Now()
	src := &fakeACRTokens{tok: ACRToken{RefreshToken: "r", ExpiresAt: now.Add(3 * time.Hour)}}
	k := &ACRKeychain{Tokens: src, now: func() time.Time { return now }}
	reg := registryOf(t, "contoso.azurecr.io/a:1")
	for range 3 {
		_, err := k.Resolve(reg)
		require.NoError(t, err)
	}
	assert.EqualValues(t, 1, src.calls.Load())
	now = now.Add(3*time.Hour - ecrRefreshMargin + time.Minute)
	_, err := k.Resolve(reg)
	require.NoError(t, err)
	assert.EqualValues(t, 2, src.calls.Load(), "a token inside the refresh margin is replaced")
}

func TestACRKeychain_TokenFailureIsNotAnonymous(t *testing.T) {
	k := &ACRKeychain{Tokens: &fakeACRTokens{err: errors.New("no azure connector")}}
	_, err := k.Resolve(registryOf(t, "contoso.azurecr.io/a:1"))
	require.ErrorContains(t, err, "no azure connector")
}
