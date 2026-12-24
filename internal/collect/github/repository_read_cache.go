package github

import (
	"context"
	"sync"
)

// One repository's reads share its tree listing and file contents: the five
// source readers ask for overlapping files, and the batched reads of
// source_prefetch.go land here before any reader asks. The bounds cover the
// per-reader file caps together (300 + 300 + 50 + 400 files); with
// workflowConcurrency repositories in flight they bound what the source scan
// retains at once.
const (
	repositoryCacheBytes   = 16 << 20
	repositoryCacheEntries = 1200
)

// URL contains the exact base, repository, ref, path and request options. These
// two readers always use GET with the same Accept header. Authorization is part
// of the key even though a cache normally serves only one installation token.
type repositoryReadKey struct{ URL, Token string }
type repositoryCacheContextKey struct{}
type repositoryReadCache struct {
	mu    sync.Mutex
	trees map[repositoryReadKey]treeResponse
	files map[repositoryReadKey]string
	// emptyTrees are listings GitHub answered 409 (an empty repository).
	emptyTrees map[repositoryReadKey]bool
	bytes      int
	entries    int
	closed     bool
	// What this repository's reads proved, for the stored derivation
	// (repository_derivation.go): the tree SHA they saw, and whether any of
	// them failed or stopped early.
	treeSHA    string
	incomplete bool
	// degraded holds, per declared kind, the worst coverage any read left it
	// with. A kind that is absent was read in full.
	degraded map[string]string
}

func withRepositoryReadCache(ctx context.Context) (context.Context, *repositoryReadCache) {
	c := &repositoryReadCache{trees: map[repositoryReadKey]treeResponse{}, files: map[repositoryReadKey]string{}, emptyTrees: map[repositoryReadKey]bool{}}
	return context.WithValue(ctx, repositoryCacheContextKey{}, c), c
}

func repositoryCache(ctx context.Context) *repositoryReadCache {
	c, _ := ctx.Value(repositoryCacheContextKey{}).(*repositoryReadCache)
	return c
}

// Accounting includes payload/key bytes and a conservative per-entry allowance;
// entry count bounds the remaining map/slice overhead. Oversized reads remain
// usable by their caller but are not retained. No raw content reaches storage.
func (c *repositoryReadCache) admit(key repositoryReadKey, payload int) bool {
	size := payload + len(key.URL) + len(key.Token) + 128
	if c.closed || c.entries >= repositoryCacheEntries || size > repositoryCacheBytes-c.bytes {
		return false
	}
	c.bytes += size
	c.entries++
	return true
}

func cloneRepositoryTree(tree treeResponse) treeResponse {
	tree.Tree = append(tree.Tree[:0:0], tree.Tree...)
	return tree
}

func (c *repositoryReadCache) tree(key repositoryReadKey) (treeResponse, bool) {
	if c == nil {
		return treeResponse{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	tree, ok := c.trees[key]
	return cloneRepositoryTree(tree), ok
}

func (c *repositoryReadCache) rememberTree(key repositoryReadKey, tree treeResponse) {
	if c == nil || tree.Tree == nil || tree.Truncated {
		return
	}
	size := 0
	for _, entry := range tree.Tree {
		size += len(entry.Path) + len(entry.Type) + 64
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.trees[key]; !exists && c.admit(key, size) {
		c.trees[key] = cloneRepositoryTree(tree)
	}
}

// rememberEmpty records that the listing behind key is of an empty repository.
func (c *repositoryReadCache) rememberEmpty(key repositoryReadKey) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.emptyTrees[key] = true
	}
}

func (c *repositoryReadCache) empty(key repositoryReadKey) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.emptyTrees[key]
}

func (c *repositoryReadCache) file(key repositoryReadKey) (string, bool) {
	if c == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	content, ok := c.files[key]
	return content, ok
}

func (c *repositoryReadCache) rememberFile(key repositoryReadKey, content string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.files[key]; !exists && c.admit(key, len(content)) {
		c.files[key] = content
	}
}

// markIncomplete records that a read of this repository failed, or saw
// something a later read of the same tree may not (a truncated listing, a
// branch that moved), so what was derived from it must not be stored as the
// repository's content. A read stopped by a per-repository file cap is not
// that: the cap stops every read of the tree at the same file, so it only
// degrades the kind to partial and the derivation is stored.
func (c *repositoryReadCache) markIncomplete() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.incomplete = true
}

// degrade records that the read behind kinds was no better than level. Unlike
// markIncomplete it does not stop the derivation being stored: a file skipped
// for its size is skipped on every read of the same tree, and still leaves
// what the repository declares unread.
func (c *repositoryReadCache) degrade(level string, kinds ...string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.degradeLocked(level, kinds)
}

func (c *repositoryReadCache) degradeLocked(level string, kinds []string) {
	if c.degraded == nil {
		c.degraded = map[string]string{}
	}
	for _, kind := range kinds {
		if prev, ok := c.degraded[kind]; !ok || coverageRank(level) > coverageRank(prev) {
			c.degraded[kind] = level
		}
	}
}

// coverage returns every declared kind's coverage as the file reads left it.
// With no cache nothing was recorded, which is unknown rather than complete.
func (c *repositoryReadCache) coverage() map[string]string {
	if c == nil {
		return uniformCoverage(coverageUnknown)
	}
	out := uniformCoverage(coverageComplete)
	c.mu.Lock()
	defer c.mu.Unlock()
	for kind, level := range c.degraded {
		out[kind] = level
	}
	return out
}

// observeTree records the SHA of a tree listing. Two listings of one
// repository in one sync that disagree mean the branch moved mid-read, so the
// derived rows belong to neither tree.
func (c *repositoryReadCache) observeTree(sha string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.treeSHA != "" && c.treeSHA != sha {
		c.incomplete = true
		c.degradeLocked(coveragePartial, declaredKinds)
		return
	}
	c.treeSHA = sha
}

// observed returns the tree SHA the reads saw ("" when none did) and whether
// every read completed.
func (c *repositoryReadCache) observed() (treeSHA string, complete bool) {
	if c == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.treeSHA, !c.incomplete
}

func (c *repositoryReadCache) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trees, c.files, c.emptyTrees = nil, nil, nil
	c.bytes, c.entries, c.closed = 0, 0, true
}
