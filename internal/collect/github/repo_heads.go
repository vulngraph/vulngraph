package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// headsBatchSize is how many repositories one heads query asks about. It
// requests no connection, so GitHub charges the query one point whatever the
// batch size.
const headsBatchSize = 100

// collectRepoHeads returns, for each non-archived repository with a default
// branch, the SHA of the tree that branch points at now, read over GraphQL a
// hundred repositories a query. It is what lets an unchanged repository be
// served from its stored derivation (repository_derivation.go) with no REST
// request at all: before it, every repository's tree was listed every sweep
// only to learn that it had not changed.
//
// A repository is absent when its head was not read (a failed batch or
// alias), or when GraphQL names a different default branch than the listing;
// an empty repository (no commit on any branch) maps to "". Either way it is
// read the way it was before, from its tree listing.
func (c *Collector) collectRepoHeads(ctx context.Context, baseURL, token string, repos []repo) map[string]string {
	var targets []repo
	for _, r := range repos {
		if !r.Archived && r.DefaultBranch != "" && strings.Contains(r.FullName, "/") {
			targets = append(targets, r)
		}
	}
	out := make(map[string]string, len(targets))
	unread := 0
	for start := 0; start < len(targets); start += headsBatchSize {
		batch := targets[start:min(start+headsBatchSize, len(targets))]
		got, err := c.headsBatch(ctx, baseURL, token, batch)
		if err != nil {
			unread += len(batch)
			log.FromContext(ctx).Debug().Err(err).Int("repos", len(batch)).Msg("github: heads batch unread; those repositories list their trees")
			continue
		}
		maps.Copy(out, got)
		unread += len(batch) - len(got)
	}
	if unread > 0 {
		log.FromContext(ctx).Debug().Int("unread", unread).Int("targets", len(targets)).
			Msg("github: some default-branch heads unread; those repositories list their trees")
	}
	return out
}

type headsResponse struct {
	Data map[string]*struct {
		DefaultBranchRef *struct {
			Name   string `json:"name"`
			Target *struct {
				Tree *struct {
					OID string `json:"oid"`
				} `json:"tree"`
			} `json:"target"`
		} `json:"defaultBranchRef"`
	} `json:"data"`
	Errors []graphQLError `json:"errors"`
}

// graphQLError is one entry of a GraphQL response's errors. An error with a
// path concerns the alias the path starts with; one without concerns the
// whole query.
type graphQLError struct {
	Type    string `json:"type"`
	Path    []any  `json:"path"`
	Message string `json:"message"`
}

// failedAliases returns the aliases the errors name, or an error when one of
// them concerns the whole query.
func failedAliases(errs []graphQLError) (map[string]bool, error) {
	failed := map[string]bool{}
	for _, e := range errs {
		if len(e.Path) == 0 {
			return nil, fmt.Errorf("query rejected: %s", e.Message)
		}
		if alias, ok := e.Path[0].(string); ok {
			failed[alias] = true
		}
	}
	return failed, nil
}

func (c *Collector) headsBatch(ctx context.Context, baseURL, token string, batch []repo) (map[string]string, error) {
	var q strings.Builder
	q.WriteString("query {")
	for i, r := range batch {
		owner, name, _ := strings.Cut(r.FullName, "/")
		fmt.Fprintf(&q, " r%d: repository(owner:%q, name:%q){ defaultBranchRef{ name target{ ... on Commit{ tree{ oid } } } } }", i, owner, name)
	}
	q.WriteString(" }")
	var resp headsResponse
	if err := c.postGraphQL(ctx, baseURL, token, q.String(), &resp, 0); err != nil {
		return nil, fmt.Errorf("headsBatch: %w", err)
	}
	failed, err := failedAliases(resp.Errors)
	if err != nil {
		return nil, fmt.Errorf("headsBatch: %w", err)
	}
	if resp.Data == nil {
		return nil, fmt.Errorf("headsBatch: query returned no data")
	}
	out := map[string]string{}
	for i, r := range batch {
		alias := fmt.Sprintf("r%d", i)
		data := resp.Data[alias]
		if failed[alias] || data == nil {
			continue
		}
		ref := data.DefaultBranchRef
		if ref == nil {
			out[r.FullName] = "" // read: the branch has no commit yet
			continue
		}
		if ref.Name != r.DefaultBranch {
			continue
		}
		if t := ref.Target; t != nil && t.Tree != nil && isGitSHA(t.Tree.OID) {
			out[r.FullName] = t.Tree.OID
		}
	}
	return out, nil
}

// isGitSHA reports whether s is a full hexadecimal object ID (SHA-1 or SHA-256).
func isGitSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, ch := range s {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// postGraphQL sends one GraphQL query and decodes the answer into out,
// refusing a body larger than maxBody bytes (0 is no bound).
func (c *Collector) postGraphQL(ctx context.Context, baseURL, token, query string, out any, maxBody int64) error {
	body, err := json.Marshal(map[string]string{"query": query})
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, graphQLURL(baseURL), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	return c.doJSONLimit(req, http.StatusOK, out, maxBody)
}
