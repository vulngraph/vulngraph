package github

import (
	"container/list"
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

// GitHub answers a GET carrying If-None-Match with 304 Not Modified when the
// resource still has that ETag, and a 304 made with an Authorization header
// is not charged to the rate limit. So the body of each small GET is kept
// with its ETag, and the next sweep asks for it conditionally: an unchanged
// repository's metadata, tree or file then costs nothing from the
// installation's hourly budget.
//
// The store lives on the Collector, which outlives one sweep and is shared by
// every connector, so each installation (base URL and installation ID) has a
// cache of its own: one installation's body is never served to another.
// Within an installation an entry is keyed by URL and Accept, not by token,
// since installation tokens rotate every sweep. A request whose ctx names no
// installation is sent unconditionally.
//
// Memory is bounded twice: an installation's cache by etagScopeBytes (its own
// LRU), and every installation's together by etagStoreBytes. Past the second,
// the installations used least recently are dropped whole; an installation
// unused for etagScopeIdle (a deleted connector, a rotated installation) is
// dropped too.
const (
	etagScopeBytes = 32 << 20
	etagStoreBytes = 48 << 20
	etagScopeIdle  = 24 * time.Hour
	etagMaxBody    = 512 << 10
)

// etagStore holds one etagCache per installation.
type etagStore struct {
	mu      sync.Mutex
	max     int
	idle    time.Duration
	now     func() time.Time
	byScope map[string]*etagScope
}

type etagScope struct {
	cache    *etagCache
	lastUsed time.Time
}

func newETagStore() *etagStore {
	return &etagStore{max: etagStoreBytes, idle: etagScopeIdle, now: time.Now, byScope: map[string]*etagScope{}}
}

// forScope is scope's cache, created on first use; nil for no scope. Each call
// marks the scope used and enforces the store's bounds on the others.
func (s *etagStore) forScope(scope string) *etagCache {
	if s == nil || scope == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	sc, ok := s.byScope[scope]
	if !ok {
		sc = &etagScope{cache: newETagCache(etagScopeBytes)}
		s.byScope[scope] = sc
	}
	sc.lastUsed = now
	total := 0
	for name, other := range s.byScope {
		if name != scope && now.Sub(other.lastUsed) > s.idle {
			delete(s.byScope, name)
			continue
		}
		total += other.cache.size()
	}
	for total > s.max {
		victim, oldest := "", now
		for name, other := range s.byScope {
			if name != scope && !other.lastUsed.After(oldest) {
				victim, oldest = name, other.lastUsed
			}
		}
		if victim == "" {
			break // only this installation is left; its own bound holds it
		}
		total -= s.byScope[victim].cache.size()
		delete(s.byScope, victim)
	}
	return sc.cache
}

type etagScopeKey struct{}

// withETagScope names the installation ctx's requests are made for.
func withETagScope(ctx context.Context, baseURL, installationID string) context.Context {
	return context.WithValue(ctx, etagScopeKey{}, baseURL+"\x00"+installationID)
}

func etagScopeOf(ctx context.Context) string {
	s, _ := ctx.Value(etagScopeKey{}).(string)
	return s
}

type etagEntry struct {
	key, etag string
	body      []byte
}

type etagCache struct {
	mu      sync.Mutex
	max     int
	bytes   int
	lru     *list.List // front: most recently used
	entries map[string]*list.Element
}

func newETagCache(maxBytes int) *etagCache {
	return &etagCache{max: maxBytes, lru: list.New(), entries: map[string]*list.Element{}}
}

// etagCacheable reports whether req's answer may be kept. No GHAS alert body
// is: a secret-scanning alert is read with hide_secret=true, but an alert
// body is the one answer that could ever carry a leaked credential, so it is
// never held past the request that read it.
func etagCacheable(req *http.Request) bool {
	p := req.URL.Path
	return !strings.Contains(p, "/secret-scanning/") && !strings.Contains(p, "/code-scanning/")
}

func etagKey(req *http.Request) string {
	return req.URL.String() + "\x00" + req.Header.Get("Accept")
}

func (c *etagCache) get(key string) (etag string, body []byte, ok bool) {
	if c == nil {
		return "", nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return "", nil, false
	}
	c.lru.MoveToFront(el)
	e := el.Value.(*etagEntry)
	return e.etag, e.body, true
}

func (c *etagCache) put(key, etag string, body []byte) {
	if c == nil || etag == "" || len(body) > etagMaxBody {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.bytes -= entrySize(el.Value.(*etagEntry))
		c.lru.Remove(el)
		delete(c.entries, key)
	}
	e := &etagEntry{key: key, etag: etag, body: body}
	c.entries[key] = c.lru.PushFront(e)
	c.bytes += entrySize(e)
	for c.bytes > c.max && c.lru.Len() > 0 {
		last := c.lru.Back()
		old := last.Value.(*etagEntry)
		c.bytes -= entrySize(old)
		c.lru.Remove(last)
		delete(c.entries, old.key)
	}
}

// forget drops key: its resource answered with something other than the body.
func (c *etagCache) forget(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.bytes -= entrySize(el.Value.(*etagEntry))
		c.lru.Remove(el)
		delete(c.entries, key)
	}
}

// size is the bytes the cache holds.
func (c *etagCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

func entrySize(e *etagEntry) int { return len(e.key) + len(e.etag) + len(e.body) + 64 }
