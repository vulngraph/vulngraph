package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type searchItem struct {
	repo, sha string
	date      time.Time
}

// commitSearchServer answers /search/commits from items keyed by tag; a tag in
// fail gets that status instead.
func commitSearchServer(t *testing.T, items map[string][]searchItem, fail map[string]int, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/search/commits", r.URL.Path)
		calls.Add(1)
		q := r.URL.Query().Get("q")
		fields := strings.Fields(q)
		require.Len(t, fields, 2, q)
		tag := strings.TrimPrefix(fields[0], "hash:")
		require.Equal(t, "org:example-corp", fields[1])
		if status := fail[tag]; status != 0 {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(status)
			return
		}
		var out []map[string]any
		for _, it := range items[tag] {
			out = append(out, map[string]any{
				"sha":        it.sha,
				"commit":     map[string]any{"committer": map[string]any{"date": it.date.Format(time.RFC3339)}},
				"repository": map[string]any{"full_name": it.repo},
			})
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"total_count": len(out), "items": out}))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func noSearchSpacing(t *testing.T) {
	prev := commitSearchSpacing
	commitSearchSpacing = 0
	t.Cleanup(func() { commitSearchSpacing = prev })
}

func commitCandidates(cands ...asset.ImageTagCandidate) imageTagCandidates {
	return func(context.Context, int) ([]asset.ImageTagCandidate, error) { return cands, nil }
}

func installRepos(names ...string) []repo {
	out := make([]repo, 0, len(names))
	for _, n := range names {
		out = append(out, repo{FullName: n, Owner: appAccount{Login: "example-corp", Type: "Organization"}})
	}
	return out
}

func TestCollectImageCommits_Verdicts(t *testing.T) {
	noSearchSpacing(t)
	pushed := time.Date(2026, 5, 20, 13, 0, 0, 0, time.UTC)
	before, after := pushed.Add(-48*time.Hour), pushed.Add(48*time.Hour)
	items := map[string][]searchItem{
		"abc1234": {{"example-corp/infra-tools", "abc1234aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", before}},
		"bbb2222": {{"example-corp/infra-tools", "bbb2222aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", before},
			{"example-corp/other", "bbb2222ccccccccccccccccccccccccccccccccc", before}},
		"ccc3333": {{"example-corp/infra-tools", "ccc3333aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", after}},
		// A search hit in a repository the installation does not list is not
		// a readable repository's commit.
		"ddd4444": {{"elsewhere/repo", "ddd4444aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", before}},
		// Two commits of one repository sharing the prefix still name one repository.
		"eee5555": {{"example-corp/infra-tools", "eee5555aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", before},
			{"example-corp/infra-tools", "eee5555bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", before}},
	}
	var calls atomic.Int32
	srv := commitSearchServer(t, items, nil, &calls)
	c := newTestCollector(srv)
	cand := func(tag string) asset.ImageTagCandidate {
		return asset.ImageTagCandidate{ImageID: "image/sha256:" + tag, Path: "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app", Tag: tag, PushedAt: pushed}
	}
	c.SetImageTagCandidates(commitCandidates(cand("abc1234"), cand("bbb2222"), cand("ccc3333"), cand("ddd4444"),
		cand("fff6666"), cand("eee5555"), cand("1234567")))

	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", installRepos("example-corp/infra-tools", "example-corp/other"), pushed)

	verdicts := map[string]string{}
	for _, r := range rows {
		require.Equal(t, asset.TypeDeclaredImageCommit, r.Type)
		require.Equal(t, asset.ImageCommitID(r.Metadata["target_id"]), r.ID)
		require.Equal(t, "2", r.Metadata[asset.MetaImageCommitRepos])
		verdicts[r.Metadata[asset.MetaImageCommitTag]] = r.Metadata[asset.MetaImageCommitVerdict]
	}
	require.Equal(t, map[string]string{
		"abc1234": asset.ImageCommitMatch,
		"bbb2222": asset.ImageCommitAmbiguous,
		"ccc3333": asset.ImageCommitAfterPush,
		"ddd4444": asset.ImageCommitNoMatch,
		"fff6666": asset.ImageCommitNoMatch,
		"eee5555": asset.ImageCommitMatch,
	}, verdicts, "an all-digit tag is never searched")
	require.EqualValues(t, 6, calls.Load())

	match := rows[0]
	require.Equal(t, "example-corp/infra-tools", match.Metadata["repo"])
	require.Equal(t, "example-corp/infra-tools", match.Region)
	require.Equal(t, "abc1234aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", match.Metadata[asset.MetaImageCommitSHA])
	require.Equal(t, before.Format(time.RFC3339), match.Metadata[asset.MetaImageCommitDate])
	require.Empty(t, rows[1].Metadata["repo"], "an ambiguous tag names no repository")
}

// A failed or rate-limited search stops the checks: the images not yet
// searched get no row, so they are not recorded as "no match".
func TestCollectImageCommits_FailedSearchLeavesTheRestUnchecked(t *testing.T) {
	noSearchSpacing(t)
	var calls atomic.Int32
	srv := commitSearchServer(t, map[string][]searchItem{
		"abc1234": {{"example-corp/infra-tools", "abc1234aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", time.Time{}}},
	}, map[string]int{"bbb2222": http.StatusForbidden}, &calls)
	c := newTestCollector(srv)
	c.SetImageTagCandidates(commitCandidates(
		asset.ImageTagCandidate{ImageID: "image/sha256:a", Path: "ghcr.io/example-corp/app", Tag: "abc1234"},
		asset.ImageTagCandidate{ImageID: "image/sha256:b", Path: "ghcr.io/example-corp/app", Tag: "bbb2222"},
		asset.ImageTagCandidate{ImageID: "image/sha256:c", Path: "ghcr.io/example-corp/app", Tag: "ccc3333"},
	))
	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", installRepos("example-corp/infra-tools"), time.Now())
	require.Len(t, rows, 1)
	require.Equal(t, asset.ImageCommitMatch, rows[0].Metadata[asset.MetaImageCommitVerdict],
		"an unknown push time cannot refute the commit")
	require.EqualValues(t, 2, calls.Load(), "nothing is searched after the failure")
}

func TestCollectImageCommits_NoCandidatesNoSearch(t *testing.T) {
	var calls atomic.Int32
	srv := commitSearchServer(t, nil, nil, &calls)
	c := newTestCollector(srv)
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", installRepos("example-corp/a"), time.Now()),
		"unwired: nothing is checked")
	c.SetImageTagCandidates(func(context.Context, int) ([]asset.ImageTagCandidate, error) {
		return nil, errors.New("clickhouse down")
	})
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", installRepos("example-corp/a"), time.Now()))
	require.Zero(t, calls.Load())
}

func TestCommitShapedTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"c0ffee1": true, "0123abc": true, strings.Repeat("a1", 20): true,
		"abc123": false, "1234567": false, "20240611": false, strings.Repeat("a", 41): false,
		"ABC1234": false, "v1.2.3": false, "latest": false, "": false, "abc1234-dirty": false,
	} {
		require.Equal(t, want, asset.CommitShapedTag(tag), tag)
	}
}
