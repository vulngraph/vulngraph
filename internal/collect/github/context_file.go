package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ctxBatchSize is how many repositories one GraphQL query asks about, each for
// one blob of at most note.MaxContextFileBytes.
const ctxBatchSize = 50

type ctxBlob struct {
	OID         string  `json:"oid"`
	Text        *string `json:"text"`
	ByteSize    int     `json:"byteSize"`
	IsTruncated bool    `json:"isTruncated"`
}

type ctxResponse struct {
	Data   map[string]map[string]*ctxBlob `json:"data"`
	Errors []struct {
		Path    []any  `json:"path"`
		Message string `json:"message"`
	} `json:"errors"`
}

// collectContextFiles reads each non-archived repo's .vulngraph/context.yaml on
// its default branch (HEAD, never another ref) and returns, by repo full name,
// the metadata for the repo asset: the file's state, its blob SHA and the claims
// it derives (asset.MetaContext*). A file larger than note.MaxContextFileBytes is
// dropped whole and counted, never cut.
//
// Batched over GraphQL like collectCodeowners, one blob per repo. Best-effort: a
// rejected batch or an unreadable repo is stated "unread", which is neither
// "absent" nor an empty file: the claims already derived from it are withheld
// until it is read again, and not retired. An unread repo carries its stored
// counts and SHA forward, so the asset still says what was last read.
func (c *Collector) collectContextFiles(ctx context.Context, baseURL, token string, repos []repo) map[string]map[string]string {
	targets := make([]repo, 0, len(repos))
	for _, r := range repos {
		if !r.Archived && r.DefaultBranch != "" && strings.Contains(r.FullName, "/") {
			targets = append(targets, r)
		}
	}
	out := map[string]map[string]string{}
	var unread []string
	for start := 0; start < len(targets); start += ctxBatchSize {
		batch := targets[start:min(start+ctxBatchSize, len(targets))]
		got, failed, err := c.contextBatch(ctx, baseURL, token, batch)
		if err != nil {
			for _, r := range batch {
				unread = append(unread, r.FullName)
			}
			log.FromContext(ctx).Debug().Err(err).Int("repos", len(batch)).Msg("context files: batch skipped")
			continue
		}
		unread = append(unread, failed...)
		for name, meta := range got {
			out[name] = meta
		}
	}
	if len(unread) > 0 {
		c.markContextUnread(ctx, out, unread)
		log.FromContext(ctx).Warn().Int("unread", len(unread)).Int("targets", len(targets)).
			Msg("context files: some repos unread this sweep; their claims are withheld until they are read")
	}
	return out
}

// markContextUnread states each unread repo "unread", with the SHA and counts
// stored from the last read when they can be looked up.
func (c *Collector) markContextUnread(ctx context.Context, out map[string]map[string]string, unread []string) {
	var prior map[string]map[string]string
	if c.priorRepoMeta != nil {
		var err error
		if prior, err = c.priorRepoMeta(ctx, unread); err != nil {
			log.FromContext(ctx).Warn().Err(err).Int("repos", len(unread)).Msg("context files: stored state unreadable")
		}
	}
	for _, name := range unread {
		meta := map[string]string{asset.MetaContextFile: asset.ContextFileUnread}
		for _, k := range []string{asset.MetaContextSHA, asset.MetaContextSkipped, asset.MetaContextIgnored, asset.MetaContextReason} {
			if v := prior[name][k]; v != "" {
				meta[k] = v
			}
		}
		out[name] = meta
	}
}

// contextBatch asks for the context file of a batch of repos and returns the
// metadata of each repo that was read, plus those whose lookup failed.
func (c *Collector) contextBatch(ctx context.Context, baseURL, token string, batch []repo) (map[string]map[string]string, []string, error) {
	var q strings.Builder
	q.WriteString("query {")
	for i, r := range batch {
		owner, name, _ := strings.Cut(r.FullName, "/")
		fmt.Fprintf(&q, " r%d: repository(owner:%q, name:%q){ f: object(expression:%q){ ... on Blob { oid text byteSize isTruncated } } }",
			i, owner, name, "HEAD:"+note.ContextFilePath)
	}
	q.WriteString(" }")

	body, err := json.Marshal(map[string]string{"query": q.String()})
	if err != nil {
		return nil, nil, fmt.Errorf("contextBatch: encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, graphQLURL(baseURL), bytes.NewReader(body))
	if err != nil {
		return nil, nil, fmt.Errorf("contextBatch: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")

	var resp ctxResponse
	if err := c.doJSON(req, http.StatusOK, &resp); err != nil {
		return nil, nil, fmt.Errorf("contextBatch: %w", err)
	}
	failed := map[string]bool{}
	for _, e := range resp.Errors {
		if len(e.Path) == 0 {
			return nil, nil, fmt.Errorf("contextBatch: query rejected: %s", e.Message)
		}
		if alias, ok := e.Path[0].(string); ok {
			failed[alias] = true
		}
	}
	if resp.Data == nil {
		return nil, nil, fmt.Errorf("contextBatch: query returned no data")
	}

	out := map[string]map[string]string{}
	var unread []string
	for i, r := range batch {
		alias := fmt.Sprintf("r%d", i)
		files, ok := resp.Data[alias]
		if failed[alias] || !ok || files == nil {
			unread = append(unread, r.FullName)
			continue
		}
		out[r.FullName] = contextMetadata(r.FullName, files["f"])
	}
	return out, unread, nil
}

// contextMetadata is the asset metadata for one repo that was read: blob is nil
// when the repo has no file.
func contextMetadata(repoName string, blob *ctxBlob) map[string]string {
	if blob == nil {
		return map[string]string{asset.MetaContextFile: asset.ContextFileAbsent}
	}
	meta := map[string]string{asset.MetaContextFile: asset.ContextFilePresent, asset.MetaContextSHA: blob.OID}
	var res note.ContextResult
	switch {
	case blob.IsTruncated || blob.ByteSize > note.MaxContextFileBytes:
		res = note.ContextResult{Skipped: 1, Reason: fmt.Sprintf("the file is larger than %d bytes", note.MaxContextFileBytes)}
	case blob.Text == nil:
		res = note.ContextResult{Skipped: 1, Reason: "the file is not text"}
	default:
		res = note.ParseContextFile(repoName, *blob.Text)
	}
	meta[asset.MetaContextSkipped] = strconv.Itoa(res.Skipped)
	meta[asset.MetaContextIgnored] = strconv.Itoa(res.Ignored)
	if res.Reason != "" {
		meta[asset.MetaContextReason] = res.Reason
	}
	if len(res.Claims) > 0 {
		if b, err := json.Marshal(res.Claims); err == nil {
			meta[asset.MetaContextClaims] = string(b)
		}
	}
	return meta
}
