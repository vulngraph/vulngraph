package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// maxImageCommitChecks bounds the commit searches of one sweep. GitHub's
	// search API allows 30 requests a minute; this many fit in well under one.
	maxImageCommitChecks = 20
	// commitSearchMaxBody bounds one search answer: per_page is small.
	commitSearchMaxBody = 1 << 20
	// pushClockSlack tolerates skew between the committer's clock and the
	// registry's push time.
	pushClockSlack = time.Hour
)

// commitSearchSpacing keeps the searches inside the search API's minute
// budget. A variable so tests need not sleep.
var commitSearchSpacing = 2100 * time.Millisecond

// imageTagCandidates returns up to limit images whose tag is commit-shaped and
// has no current commit check (asset.ImageTagCandidate).
type imageTagCandidates func(ctx context.Context, limit int) ([]asset.ImageTagCandidate, error)

// SetImageTagCandidates wires the images whose tags the collector checks
// against commits (cmd/graph/worker.go passes asset.Service's reader). Without
// it no tag is checked and no image is linked by its tag.
func (c *Collector) SetImageTagCandidates(fn imageTagCandidates) { c.imageTags = fn }

// commitHit is one repository holding a commit the tag prefixes.
type commitHit struct {
	repo, sha   string
	committedAt time.Time
}

// collectImageCommits checks commit-shaped image tags against the commits of
// the installation's repositories: an image whose tag is a commit of exactly
// one repository, committed before the image was pushed, was built from that
// repository. Each checked image gets one declared_image_commit row, a miss
// included, so it is not searched again every sweep. A search that fails, or a
// rate limit, stops the checks: the rest stay unchecked, never "no match".
func (c *Collector) collectImageCommits(ctx context.Context, baseURL, token string, repos []repo, now time.Time) []asset.Asset {
	if c.imageTags == nil || len(repos) == 0 {
		return nil
	}
	logger := log.FromContext(ctx)
	candidates, err := c.imageTags(ctx, maxImageCommitChecks)
	if err != nil {
		logger.Warn().Err(err).Msg("github: image tags unreadable; no tag was checked against commits")
		return nil
	}
	readable := make(map[string]bool, len(repos))
	owners := map[string]string{}
	for _, r := range repos {
		readable[strings.ToLower(r.FullName)] = true
		owners[r.Owner.Login] = r.Owner.Type
	}
	qualifiers := make([]string, 0, len(owners))
	for login, kind := range owners {
		if login == "" {
			continue
		}
		if kind == "User" {
			qualifiers = append(qualifiers, "user:"+login)
		} else {
			qualifiers = append(qualifiers, "org:"+login)
		}
	}
	sort.Strings(qualifiers)

	var out []asset.Asset
	searches := 0
	for _, cand := range candidates {
		if !asset.CommitShapedTag(cand.Tag) {
			continue
		}
		var hits []commitHit
		for _, q := range qualifiers {
			if searches > 0 && !waitFor(ctx, commitSearchSpacing) {
				return out
			}
			searches++
			found, err := c.searchCommits(ctx, baseURL, token, cand.Tag, q)
			if err != nil {
				logger.Warn().Err(err).Int("checked", len(out)).Int("candidates", len(candidates)).
					Msg("github: commit search stopped; the remaining image tags stay unchecked")
				return out
			}
			for _, h := range found {
				if readable[strings.ToLower(h.repo)] {
					hits = append(hits, h)
				}
			}
		}
		out = append(out, imageCommitRow(cand, hits, len(repos), now))
	}
	if len(out) > 0 {
		logger.Info().Int("checked", len(out)).Msg("github: image tags checked against commits")
	}
	return out
}

// imageCommitRow records one image's verdict.
func imageCommitRow(cand asset.ImageTagCandidate, hits []commitHit, searched int, now time.Time) asset.Asset {
	meta := map[string]string{
		"target_id":                  cand.ImageID,
		"image":                      cand.Path,
		asset.MetaImageCommitTag:     cand.Tag,
		asset.MetaImageCommitRepos:   strconv.Itoa(searched),
		asset.MetaImageCommitVerdict: asset.ImageCommitNoMatch,
	}
	repos := map[string]commitHit{}
	for _, h := range hits {
		repos[strings.ToLower(h.repo)] = h
	}
	region := ""
	switch {
	case len(repos) > 1:
		meta[asset.MetaImageCommitVerdict] = asset.ImageCommitAmbiguous
	case len(repos) == 1:
		var h commitHit
		for _, only := range repos {
			h = only
		}
		meta["repo"], meta[asset.MetaImageCommitSHA] = h.repo, h.sha
		meta[asset.MetaImageCommitDate] = h.committedAt.UTC().Format(time.RFC3339)
		meta[asset.MetaImageCommitVerdict] = asset.ImageCommitMatch
		if !cand.PushedAt.IsZero() && h.committedAt.After(cand.PushedAt.Add(pushClockSlack)) {
			meta[asset.MetaImageCommitVerdict] = asset.ImageCommitAfterPush
		}
		region = h.repo
	}
	return asset.Asset{
		ID:           asset.ImageCommitID(cand.ImageID),
		Name:         cand.Path + ":" + cand.Tag,
		Type:         "declared_image_commit", // asset.TypeDeclaredImageCommit, spelled out for TestNonInventoryTypesCoversEveryDeclaredProducer
		Region:       region,
		DiscoveredAt: now,
		LastSeen:     now,
		Metadata:     meta,
	}
}

// searchCommits asks GitHub's commit search for the commits a tag prefixes
// within one owner. It is sent outside doJSON on purpose: the search API has
// its own 30-a-minute budget, and its rate headers would read as the core
// budget nearly spent and stall every other read on the token.
func (c *Collector) searchCommits(ctx context.Context, baseURL, token, tag, qualifier string) ([]commitHit, error) {
	q := neturl.Values{"q": {"hash:" + tag + " " + qualifier}, "per_page": {"10"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/search/commits?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("searchCommits: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("searchCommits: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("searchCommits: %w", &apiError{status: resp.StatusCode,
			rateLimited: resp.StatusCode == http.StatusTooManyRequests || resp.Header.Get("X-RateLimit-Remaining") == "0"})
	}
	var body struct {
		IncompleteResults bool `json:"incomplete_results"`
		Items             []struct {
			SHA    string `json:"sha"`
			Commit struct {
				Committer struct {
					Date time.Time `json:"date"`
				} `json:"committer"`
			} `json:"commit"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, commitSearchMaxBody)).Decode(&body); err != nil {
		return nil, fmt.Errorf("searchCommits: decode: %w", err)
	}
	// A timed-out search is a partial answer: a missing repository would turn
	// an ambiguous tag into a match.
	if body.IncompleteResults {
		return nil, fmt.Errorf("searchCommits: GitHub returned incomplete results")
	}
	hits := make([]commitHit, 0, len(body.Items))
	for _, it := range body.Items {
		if !strings.HasPrefix(it.SHA, tag) || it.Repository.FullName == "" {
			continue
		}
		hits = append(hits, commitHit{repo: it.Repository.FullName, sha: it.SHA, committedAt: it.Commit.Committer.Date})
	}
	return hits, nil
}

// waitFor sleeps d unless ctx ends first; false means it ended.
func waitFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
