package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// keyCache is a published signing-key set shared by every verifier in this
// package (OIDC ID tokens, workload tokens, Cloud IAP assertions).
type keyCache struct {
	fetchMu   sync.Mutex // one key-set fetch at a time
	mu        sync.RWMutex
	keys      map[string]jwkKey // kid → key and its declared alg
	fetched   time.Time         // last successful key fetch
	attempted time.Time         // last fetch attempt, bounds refetch on unknown kid
}

// keyFetcher reads the current key set; it errors rather than returning none.
type keyFetcher func(ctx context.Context) (map[string]jwkKey, error)

// keyMaxBody caps a discovery document or key set read from the network.
const keyMaxBody = 1 << 20

// verificationKey returns the key for t, refetching the key set once (rate
// limited) when the kid is unknown — the issuer rotated its keys.
func (c *keyCache) verificationKey(ctx context.Context, t *jwt.Token, fetch keyFetcher) (any, error) {
	kid, _ := t.Header["kid"].(string)
	k, ok := c.lookup(kid)
	if !ok {
		if err := c.refresh(ctx, true, fetch); err != nil {
			return nil, fmt.Errorf("key refresh: %w", err)
		}
		if k, ok = c.lookup(kid); !ok {
			return nil, fmt.Errorf("unknown key id %q", kid)
		}
	}
	if !k.accepts(t.Method.Alg()) {
		return nil, fmt.Errorf("key %q does not allow algorithm %s", kid, t.Method.Alg())
	}
	return k.pub, nil
}

// lookup returns the cached key for kid, never one older than idTokenKeyMaxAge.
func (c *keyCache) lookup(kid string) (jwkKey, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if time.Since(c.fetched) >= idTokenKeyMaxAge {
		return jwkKey{}, false
	}
	k, ok := c.keys[kid]
	return k, ok
}

// refresh makes sure a key set younger than idTokenKeyMaxAge is cached,
// fetching at most one set at a time and at most once per idTokenRefetchMinGap.
// Concurrent callers wait on the fetch in flight and re-check its result. A
// failed fetch leaves the previous set in place, but a failing issuer cannot
// keep it alive: past idTokenKeyMaxAge the keys are refused however many retry
// cycles have passed.
func (c *keyCache) refresh(ctx context.Context, unknownKid bool, fetch keyFetcher) error {
	if c.state(unknownKid) == keysFresh {
		return nil
	}
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	switch c.state(unknownKid) {
	case keysFresh, keysUsableInGap:
		// Fresh (a concurrent caller just refreshed), or fetched or attempted
		// within the last minute: an unknown kid or a failing issuer must not
		// turn every request into a fetch.
		return nil
	case keysUnavailableInGap:
		return errors.New("signing keys unavailable (last fetch failed)")
	}
	c.mu.Lock()
	c.attempted = time.Now()
	c.mu.Unlock()

	// The fetch outlives the request that triggered it: a client hanging up
	// mid-fetch must not leave the attempt marked failed and refuse every
	// sign-in until the refetch gap passes.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), idTokenFetchTimeout)
	defer cancel()
	keys, err := fetch(ctx)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("no usable signing keys")
	}
	c.mu.Lock()
	c.keys = keys
	c.fetched = time.Now()
	c.mu.Unlock()
	return nil
}

type keysState int

const (
	keysStale keysState = iota // fetch now
	keysFresh
	keysUsableInGap      // cached keys still allowed, and a fetch was attempted recently
	keysUnavailableInGap // no usable keys, and a fetch was attempted recently
)

func (c *keyCache) state(unknownKid bool) keysState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	age := time.Since(c.fetched)
	have := len(c.keys) > 0 && age < idTokenKeyMaxAge
	switch {
	case have && age < idTokenKeyTTL && !unknownKid:
		return keysFresh
	case time.Since(c.attempted) < idTokenRefetchMinGap && have:
		return keysUsableInGap
	case time.Since(c.attempted) < idTokenRefetchMinGap:
		return keysUnavailableInGap
	}
	return keysStale
}

// getKeyJSON decodes a 200 response from url into out, reading at most
// keyMaxBody bytes: a larger body is truncated and so fails to decode.
func getKeyJSON(ctx context.Context, client *http.Client, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("getKeyJSON: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("getKeyJSON: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("getKeyJSON: %s: status %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, keyMaxBody)).Decode(out); err != nil {
		return fmt.Errorf("getKeyJSON: %w", err)
	}
	return nil
}
