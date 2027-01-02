package imagevuln

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/stretchr/testify/require"
)

type fakeGARTokens struct {
	calls atomic.Int32
	tok   GARToken
	err   error
}

func (f *fakeGARTokens) Token(context.Context, string) (GARToken, error) {
	f.calls.Add(1)
	return f.tok, f.err
}

func TestGARKeychainHostsAndCache(t *testing.T) {
	now := time.Now()
	src := &fakeGARTokens{tok: GARToken{AccessToken: "token", ExpiresAt: now.Add(time.Hour)}}
	k := &GARKeychain{Tokens: src, now: func() time.Time { return now }}
	for _, host := range []string{"gcr.io", "us.gcr.io", "us-central1-docker.pkg.dev"} {
		a, err := k.Resolve(registryOf(t, host+"/project/image:1"))
		require.NoError(t, err)
		config, err := a.Authorization()
		require.NoError(t, err)
		require.Equal(t, "oauth2accesstoken", config.Username)
		require.Equal(t, "token", config.Password)
	}
	for _, host := range []string{"gcr.io.evil.com", "us-docker.pkg.dev.evil.com", "fakegcr.io", "-docker.pkg.dev", "invalid-.gcr.io", "example.com"} {
		a, err := k.Resolve(registryOf(t, host+"/project/image:1"))
		require.NoError(t, err)
		require.Equal(t, authn.Anonymous, a)
	}
	require.EqualValues(t, 3, src.calls.Load())
	_, err := k.Resolve(registryOf(t, "gcr.io/project/image:1"))
	require.NoError(t, err)
	require.EqualValues(t, 3, src.calls.Load())
	now = now.Add(time.Hour - ecrRefreshMargin + time.Second)
	_, err = k.Resolve(registryOf(t, "gcr.io/project/image:1"))
	require.NoError(t, err)
	require.EqualValues(t, 4, src.calls.Load())
}
func TestGARKeychainConcurrent(t *testing.T) {
	src := &fakeGARTokens{tok: GARToken{AccessToken: "token", ExpiresAt: time.Now().Add(time.Hour)}}
	k := &GARKeychain{Tokens: src}
	reg := registryOf(t, "gcr.io/p/i:1")
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := k.Resolve(reg)
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, src.calls.Load())
}
func TestGARKeychainError(t *testing.T) {
	k := &GARKeychain{Tokens: &fakeGARTokens{err: errors.New("unavailable")}}
	_, err := k.Resolve(registryOf(t, "gcr.io/p/i:1"))
	require.ErrorContains(t, err, "unavailable")
	k = &GARKeychain{Tokens: &fakeGARTokens{}}
	_, err = k.Resolve(registryOf(t, "gcr.io/p/i:1"))
	require.ErrorContains(t, err, "empty access token")
}
