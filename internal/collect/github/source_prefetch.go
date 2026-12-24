package github

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// A repository whose tree changed is read in full: up to iacMaxFiles +
// k8sManifestMaxFiles + workflowMaxFiles + harvestMaxFiles files, each one
// REST request from the installation's hourly budget. prefetchSources reads
// the same files first, by blob ID, prefetchBatchFiles to a GraphQL query (one
// point each), into the repository's read cache, where every reader finds
// them. A file the batch did not return as plain text is read over REST by
// its reader exactly as before, which keeps how a missing, oversized or
// binary file is classified in one place.
const (
	// prefetchMinFiles is the fewest candidate files worth a query: below it
	// the REST reads cost no more.
	prefetchMinFiles = 3
	// prefetchBatchFiles and prefetchBatchBytes bound one query, the second by
	// the tree's blob sizes, so that GitHub serves it well inside its GraphQL
	// timeout and its answer inside prefetchMaxResponse.
	prefetchBatchFiles  = 50
	prefetchBatchBytes  = 2 << 20
	prefetchMaxResponse = 12 << 20

	// prefetchMaxFileBytes is the largest file read in a batch. The REST
	// contents API inlines a file only up to 1 MB and answers a larger one
	// with encoding "none", which readFileContent skips; GraphQL would return
	// its text. Batching only what REST also inlines (whichever way GitHub
	// counts a megabyte, and within iacMaxFileBytes) keeps a file's answer the
	// same whether its batch succeeded or its reader read it over REST.
	prefetchMaxFileBytes = 1_000_000
)

// sourceCandidates is every file one of r's source readers will ask for, in
// tree order, each reader's own predicate and cap applied.
func sourceCandidates(tree treeResponse) []treeEntry {
	seen := map[string]bool{}
	var out []treeEntry
	pick := func(limit int, want func(string) bool) {
		n := 0
		for _, e := range tree.Tree {
			if n >= limit {
				return
			}
			if e.Type != "blob" || !want(e.Path) {
				continue
			}
			n++
			if !seen[e.Path] {
				seen[e.Path] = true
				out = append(out, e)
			}
		}
	}
	pick(iacMaxFiles, func(p string) bool {
		return (iac.IsTerraformFile(p) || iac.IsCloudFormationCandidate(p)) && !isTestFixturePath(p)
	})
	pick(k8sManifestMaxFiles, func(p string) bool {
		return (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) && !isTestFixturePath(p)
	})
	pick(workflowMaxFiles, isActionsWorkflow)
	pick(harvestMaxFiles, harvestCandidate)
	return out
}

// prefetchSources fills r's read cache with the contents of its readers'
// files, read in GraphQL batches. Best-effort: it never marks the read
// incomplete or degrades coverage, since every file it leaves out is read by
// its reader. A failed batch ends it; the rest go over REST.
func (c *Collector) prefetchSources(ctx context.Context, baseURL, token string, r repo) {
	cache := repositoryCache(ctx)
	if cache == nil || r.Archived || r.DefaultBranch == "" {
		return
	}
	tree, ok := c.readRepoTree(ctx, baseURL, token, r)
	if !ok || tree.Tree == nil {
		return
	}
	var files []treeEntry
	for _, e := range sourceCandidates(tree) {
		if e.Size < prefetchMaxFileBytes && e.Size <= iacMaxFileBytes && isGitSHA(e.SHA) {
			files = append(files, e)
		}
	}
	if len(files) < prefetchMinFiles {
		return
	}
	for start := 0; start < len(files); {
		end, size := start, int64(0)
		for end < len(files) && end-start < prefetchBatchFiles && (end == start || size+files[end].Size <= prefetchBatchBytes) {
			size += files[end].Size
			end++
		}
		if err := c.prefetchBatch(ctx, baseURL, token, r, files[start:end], cache); err != nil {
			log.FromContext(ctx).Debug().Err(err).Str("repo", r.FullName).Int("files", len(files)-start).
				Msg("github: batched file read failed; the rest are read one by one")
			return
		}
		start = end
	}
}

type prefetchBlob struct {
	Text        *string `json:"text"`
	IsBinary    bool    `json:"isBinary"`
	IsTruncated bool    `json:"isTruncated"`
	ByteSize    int64   `json:"byteSize"`
}

type prefetchResponse struct {
	Data *struct {
		Repository map[string]*prefetchBlob `json:"repository"`
	} `json:"data"`
	Errors []graphQLError `json:"errors"`
}

func (c *Collector) prefetchBatch(ctx context.Context, baseURL, token string, r repo, files []treeEntry, cache *repositoryReadCache) error {
	owner, name, _ := strings.Cut(r.FullName, "/")
	var q strings.Builder
	fmt.Fprintf(&q, "query { repository(owner:%q, name:%q){", owner, name)
	for i, f := range files {
		fmt.Fprintf(&q, " f%d: object(oid:%q){ ... on Blob{ text isBinary isTruncated byteSize } }", i, f.SHA)
	}
	q.WriteString(" } }")
	var resp prefetchResponse
	if err := c.postGraphQL(ctx, baseURL, token, q.String(), &resp, prefetchMaxResponse); err != nil {
		return fmt.Errorf("prefetchBatch: %w", err)
	}
	for _, e := range resp.Errors {
		// An error under one file's alias leaves that file to its reader; any
		// other error says nothing about which files came back whole.
		if len(e.Path) < 2 || e.Path[0] != "repository" {
			return fmt.Errorf("prefetchBatch: query rejected: %s", e.Message)
		}
	}
	if resp.Data == nil || resp.Data.Repository == nil {
		return fmt.Errorf("prefetchBatch: query returned no repository")
	}
	for i, f := range files {
		if text, ok := plainText(resp.Data.Repository[fmt.Sprintf("f%d", i)], f.Size); ok {
			cache.rememberFile(repositoryReadKey{URL: contentsURL(baseURL, r, f.Path), Token: token}, text)
		}
	}
	return nil
}

// plainText is a blob's content when GraphQL returned all of it as text that
// is byte-for-byte what the REST read would decode: valid UTF-8 with no
// replacement character, and as long as the tree says the blob is.
func plainText(b *prefetchBlob, size int64) (string, bool) {
	if b == nil || b.Text == nil || b.IsBinary || b.IsTruncated || b.ByteSize != size || int64(len(*b.Text)) != size {
		return "", false
	}
	if !utf8.ValidString(*b.Text) || strings.ContainsRune(*b.Text, utf8.RuneError) {
		return "", false
	}
	return *b.Text, true
}
