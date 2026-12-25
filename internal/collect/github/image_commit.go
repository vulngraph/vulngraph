package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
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
	// commitSearchPage is the answer size asked for. A prefix naming more
	// commits than this is ambiguous whatever the rest say.
	commitSearchPage = 10
	// commitSearchMaxBody bounds one search answer: per_page is small.
	commitSearchMaxBody = 1 << 20
	// pushClockSlack tolerates skew between the committer's clock and the
	// registry's push time.
	pushClockSlack = time.Hour
	// recentPush is how long after a push a miss is not recorded: the commit
	// the image was built from may not be indexed by commit search yet.
	recentPush = 6 * time.Hour
)

// commitSearchSpacing keeps the searches inside the search API's minute
// budget. A variable so tests need not sleep.
var commitSearchSpacing = 2100 * time.Millisecond

// imageTagCandidates returns up to limit images whose tag is commit-shaped and
// has no current commit check by this connector (asset.ImageTagCandidate).
type imageTagCandidates func(ctx context.Context, connectorID string, limit int) ([]asset.ImageTagCandidate, error)

// SetImageTagCandidates wires the images whose tags the collector checks
// against commits (cmd/graph/worker.go passes asset.Service's reader). Without
// it no tag is checked and no image is linked by its tag.
func (c *Collector) SetImageTagCandidates(fn imageTagCandidates) { c.imageTags = fn }

// commitHit is one commit a tag prefixes.
type commitHit struct {
	repo, sha   string
	committedAt time.Time
}

// commitAnswer is one search's hits; total is GitHub's count of them, which
// exceeds len(hits) when the answer did not fit the page.
type commitAnswer struct {
	hits  []commitHit
	total int
}

// errSearchStop is a search failure that ends the sweep's checks (a rate
// limit, a refused token, a server error, a transport error); any other
// failure (a 422 for a prefix GitHub does not accept) skips one tag.
var errSearchStop = errors.New("commit search unavailable")

// collectImageCommits checks commit-shaped image tags against the commits of
// the installation's repositories: an image whose tag prefixes exactly one
// commit of exactly one of the installation's repositories, committed before
// the image was pushed, was built from that repository. Each checked image
// gets one declared_image_commit row for this connector, a miss included, so
// it is not searched again every sweep.
//
// A partial repository listing checks nothing: a repository missing from it
// would turn an ambiguous prefix into a match. A rate limit stops the checks,
// leaving the rest unchecked rather than "no match"; a miss on an image pushed
// in the last recentPush is not recorded either.
func (c *Collector) collectImageCommits(ctx context.Context, baseURL, token, connectorID string, repos []repo, reposPartial bool, now time.Time) []asset.Asset {
	if c.imageTags == nil || len(repos) == 0 || connectorID == "" {
		return nil
	}
	logger := log.FromContext(ctx)
	if reposPartial {
		logger.Warn().Msg("github: repository listing is partial; no image tag was checked against commits")
		return nil
	}
	candidates, err := c.imageTags(ctx, connectorID, maxImageCommitChecks)
	if err != nil {
		logger.Warn().Err(err).Msg("github: image tags unreadable; no tag was checked against commits")
		return nil
	}
	listed := make(map[string]bool, len(repos))
	owners := map[string]string{}
	for _, r := range repos {
		listed[strings.ToLower(r.FullName)] = true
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
		prefix, ok := commitToCheck(cand)
		if !ok {
			continue
		}
		var answer commitAnswer
		skipped := false
		for _, q := range qualifiers {
			if searches > 0 && !waitFor(ctx, commitSearchSpacing) {
				return out
			}
			searches++
			got, err := c.searchCommits(ctx, baseURL, token, prefix, q)
			if errors.Is(err, errSearchStop) {
				logger.Warn().Err(err).Int("checked", len(out)).Int("candidates", len(candidates)).
					Msg("github: commit search stopped; the remaining image tags stay unchecked")
				return out
			}
			if err != nil {
				logger.Warn().Err(err).Str("image_id", cand.ImageID).Msg("github: commit search refused one tag; it stays unchecked")
				skipped = true
				break
			}
			answer.hits = append(answer.hits, got.hits...)
			answer.total += got.total
		}
		if skipped {
			continue
		}
		row := imageCommitRow(cand, connectorID, answer, listed, len(repos), now)
		recent := !cand.PushedAt.IsZero() && now.Sub(cand.PushedAt) < recentPush
		if recent && row.Metadata[asset.MetaImageCommitVerdict] == asset.ImageCommitNoMatch {
			continue
		}
		out = append(out, row)
	}
	if len(out) > 0 {
		logger.Info().Int("checked", len(out)).Msg("github: image tags checked against commits")
	}
	return out
}

// imageCommitRow records one image's verdict. Uniqueness is judged over every
// commit the search named, not only the installation's: a prefix that is also
// a commit elsewhere names no repository.
func imageCommitRow(cand asset.ImageTagCandidate, connectorID string, answer commitAnswer, listed map[string]bool, searched int, now time.Time) asset.Asset {
	meta := map[string]string{
		asset.MetaImageCommitConnector: connectorID,
		"target_id":                    cand.ImageID,
		"image":                        cand.Path,
		asset.MetaImageCommitTag:       cand.Tag,
		asset.MetaImageCommitRepos:     strconv.Itoa(searched),
		asset.MetaImageCommitVerdict:   asset.ImageCommitNoMatch,
	}
	// An unknown push time cannot tell a miss from a commit not yet indexed:
	// the candidate read re-checks such a miss after a day, not 14.
	if !cand.PushedAt.IsZero() {
		meta[asset.MetaPushedAt] = cand.PushedAt.UTC().Format(time.RFC3339)
	}
	byRevision := viaRevision(cand)
	if byRevision {
		meta[asset.MetaImageCommitVia] = asset.ImageCommitViaRevision
	}
	commits := map[string]commitHit{}
	for _, h := range answer.hits {
		commits[strings.ToLower(h.repo)+"@"+h.sha] = h
	}
	region := ""
	switch {
	case answer.total > len(answer.hits) || len(commits) > 1:
		meta[asset.MetaImageCommitVerdict] = asset.ImageCommitAmbiguous
	case len(commits) == 1:
		var h commitHit
		for _, only := range commits {
			h = only
		}
		if !listed[strings.ToLower(h.repo)] {
			meta[asset.MetaImageCommitVerdict] = asset.ImageCommitAmbiguous
			break
		}
		// A revision links only to the repository the same annotations name:
		// a commit found elsewhere says the two disagree.
		if byRevision && !strings.EqualFold(h.repo, cand.SourceRepo) {
			meta[asset.MetaImageCommitVerdict] = asset.ImageCommitAmbiguous
			break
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
		ID:           asset.ImageCommitID(connectorID, cand.ImageID),
		Name:         cand.Path + ":" + cand.Tag,
		Type:         "declared_image_commit", // asset.TypeDeclaredImageCommit, spelled out for TestNonInventoryTypesCoversEveryDeclaredProducer
		Region:       region,
		DiscoveredAt: now,
		LastSeen:     now,
		Metadata:     meta,
	}
}

// searchCommits asks GitHub's commit search for the commits a prefix names
// within one owner. GitHub accepts a prefix of 7 characters or more (shorter
// is a 422) and leaves forks out of commit search by default; a non-fork copy
// of a repository (a mirror) is searched like any other, so its commits make a
// prefix ambiguous.
//
// It is sent outside doJSON on purpose: the search API has its own
// 30-a-minute budget, and its rate headers would read as the core budget
// nearly spent and stall every other read on the token.
func (c *Collector) searchCommits(ctx context.Context, baseURL, token, prefix, qualifier string) (commitAnswer, error) {
	q := neturl.Values{"q": {"hash:" + prefix + " " + qualifier}, "per_page": {strconv.Itoa(commitSearchPage)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/search/commits?"+q.Encode(), nil)
	if err != nil {
		return commitAnswer{}, fmt.Errorf("searchCommits: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.client.Do(req)
	if err != nil {
		return commitAnswer{}, fmt.Errorf("searchCommits: %w: %w", errSearchStop, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, limited := secondaryLimit(resp)
		limited = limited || resp.Header.Get("X-RateLimit-Remaining") == "0"
		apiErr := &apiError{status: resp.StatusCode, rateLimited: limited}
		// A 401/403 that is not a rate limit is the token refused the search:
		// every later tag would be refused the same way.
		denied := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
		if limited || denied || resp.StatusCode >= http.StatusInternalServerError {
			return commitAnswer{}, fmt.Errorf("searchCommits: %w: %w", errSearchStop, apiErr)
		}
		return commitAnswer{}, fmt.Errorf("searchCommits: %w", apiErr)
	}
	var body struct {
		TotalCount        int  `json:"total_count"`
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
		return commitAnswer{}, fmt.Errorf("searchCommits: decode: %w", err)
	}
	// A timed-out search is a partial answer: a missing repository would turn
	// an ambiguous tag into a match.
	if body.IncompleteResults {
		return commitAnswer{}, fmt.Errorf("searchCommits: GitHub returned incomplete results")
	}
	answer := commitAnswer{total: body.TotalCount}
	for _, it := range body.Items {
		if !strings.HasPrefix(it.SHA, prefix) || it.Repository.FullName == "" {
			// Not a commit this prefix names; it does not count toward total.
			answer.total--
			continue
		}
		answer.hits = append(answer.hits, commitHit{repo: it.Repository.FullName, sha: it.SHA, committedAt: it.Commit.Committer.Date})
	}
	return answer, nil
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

// revisionRE is a full or abbreviated git SHA-1, as an OCI revision
// annotation carries it.
var revisionRE = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// commitToCheck is the commit prefix an image's check searches for: its OCI
// revision annotation when its own manifest names one (the commit the build
// that pushed it recorded) and its push time is known, so the commit can be
// placed before the push; else its tag when the tag is commit-shaped.
func commitToCheck(cand asset.ImageTagCandidate) (string, bool) {
	if viaRevision(cand) {
		return strings.ToLower(cand.Revision), true
	}
	return asset.CommitPrefix(cand.Tag)
}

// viaRevision reports whether an image is checked by its OCI revision.
func viaRevision(cand asset.ImageTagCandidate) bool {
	rev := strings.ToLower(cand.Revision)
	return !cand.PushedAt.IsZero() && revisionRE.MatchString(rev) && strings.ContainsAny(rev, "abcdef")
}
