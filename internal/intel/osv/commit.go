package osv

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ValidCommit reports whether s is a complete SHA-1 or SHA-256 git object ID.
func ValidCommit(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// QueryCommits matches complete git object IDs against OSV's git range index.
// An incomplete result is a lower bound, not evidence that other advisories cleared.
// Valid commit keys in both result and incomplete are normalized to lowercase;
// invalid commits are reported in incomplete using their original spelling.
func (c *Client) QueryCommits(ctx context.Context, commits []string) (map[string][]Vuln, map[string]bool, error) {
	var ordered []string
	incomplete := map[string]bool{}
	seen := map[string]bool{}
	for _, raw := range commits {
		commit := strings.ToLower(raw)
		if !ValidCommit(commit) {
			incomplete[raw] = true
			continue
		}
		if !seen[commit] {
			seen[commit] = true
			ordered = append(ordered, commit)
		}
	}
	ids := map[string][]string{}
	for start := 0; start < len(ordered); start += maxBatch {
		pending := slices.Clone(ordered[start:min(start+maxBatch, len(ordered))])
		tokens := make([]string, len(pending))
		for page := 0; len(pending) > 0 && page < maxQueryPages; page++ {
			queries := make([]batchQuery, len(pending))
			for i, commit := range pending {
				queries[i] = batchQuery{Commit: commit, PageToken: tokens[i]}
			}
			results, err := c.queryBatch(ctx, queries)
			if err != nil {
				return nil, nil, fmt.Errorf("QueryCommits: %w", err)
			}
			if len(results) != len(pending) {
				return nil, nil, fmt.Errorf("QueryCommits: got %d results for %d queries", len(results), len(pending))
			}
			var next, nextTokens []string
			for i, r := range results {
				for _, v := range r.Vulns {
					ids[pending[i]] = append(ids[pending[i]], v.ID)
				}
				if r.NextPageToken != "" {
					next = append(next, pending[i])
					nextTokens = append(nextTokens, r.NextPageToken)
				}
			}
			pending, tokens = next, nextTokens
		}
		for _, commit := range pending {
			incomplete[commit] = true
		}
	}
	askers := map[string][]string{}
	var unique []string
	for _, commit := range ordered {
		slices.Sort(ids[commit])
		for _, id := range slices.Compact(ids[commit]) {
			if len(askers[id]) == 0 {
				unique = append(unique, id)
			}
			askers[id] = append(askers[id], commit)
		}
	}
	result := map[string][]Vuln{}
	fetchedCount := 0
	for r := range c.fetchAll(ctx, unique, time.Time{}) {
		if r.err != nil || r.skipped {
			for _, commit := range askers[r.id] {
				incomplete[commit] = true
			}
		} else {
			fetchedCount++
			if !r.v.withdrawn {
				for _, commit := range askers[r.id] {
					result[commit] = append(result[commit], r.v)
				}
			}
		}
		delete(askers, r.id)
	}
	if ctx.Err() != nil {
		return nil, nil, fmt.Errorf("QueryCommits: %w", context.Cause(ctx))
	}
	for _, waiting := range askers {
		for _, commit := range waiting {
			incomplete[commit] = true
		}
	}
	if len(unique) > 0 && fetchedCount == 0 {
		return nil, nil, fmt.Errorf("QueryCommits: all %d advisory fetches failed", len(unique))
	}
	return result, incomplete, nil
}

// GitRepo returns the repository when all named GIT ranges agree.
func (v Vuln) GitRepo() string {
	repo := ""
	for _, a := range v.affected {
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				if r.Repo == "" {
					return ""
				}
				if repo != "" && repo != r.Repo {
					return ""
				}
				repo = r.Repo
			}
		}
	}
	return repo
}

// FixedCommits returns distinct fixes only when every GIT range has one.
func (v Vuln) FixedCommits() []string {
	if v.GitRepo() == "" {
		return nil
	}
	var out []string
	for _, a := range v.affected {
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				fixed := false
				for _, e := range r.Events {
					if e.Fixed != "" {
						fixed = true
						if !slices.Contains(out, e.Fixed) {
							out = append(out, e.Fixed)
						}
					}
				}
				if !fixed {
					return nil
				}
			}
		}
	}
	return out
}

// GitRepo reports a merged hit's repository only when all records agree.
func (h Hit) GitRepo() string {
	repo := h.Vuln.GitRepo()
	for _, other := range h.others {
		if other.GitRepo() != repo {
			return ""
		}
	}
	return repo
}

// FixedCommits reports fixes only when all merged records support them.
func (h Hit) FixedCommits() []string {
	if h.GitRepo() == "" {
		return nil
	}
	fixed := h.Vuln.FixedCommits()
	slices.Sort(fixed)
	for _, other := range h.others {
		otherFixed := other.FixedCommits()
		slices.Sort(otherFixed)
		if !slices.Equal(fixed, otherFixed) {
			return nil
		}
	}
	return fixed
}
