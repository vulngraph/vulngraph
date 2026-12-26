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

// searchReply is one tag's answer: its items, a total_count above them when
// set, or a status in place of an answer.
type searchReply struct {
	items  []searchItem
	total  int
	status int
	// limited marks the status as a rate limit.
	limited bool
}

// commitSearchServer answers /search/commits from replies keyed by prefix.
func commitSearchServer(t *testing.T, replies map[string]searchReply, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/search/commits", r.URL.Path)
		calls.Add(1)
		q := r.URL.Query().Get("q")
		fields := strings.Fields(q)
		require.Len(t, fields, 2, q)
		prefix := strings.TrimPrefix(fields[0], "hash:")
		require.Equal(t, "org:example-corp", fields[1])
		reply := replies[prefix]
		if reply.status != 0 {
			if reply.limited {
				w.Header().Set("X-RateLimit-Remaining", "0")
			}
			w.WriteHeader(reply.status)
			return
		}
		out := []map[string]any{}
		for _, it := range reply.items {
			out = append(out, map[string]any{
				"sha":        it.sha,
				"commit":     map[string]any{"committer": map[string]any{"date": it.date.Format(time.RFC3339)}},
				"repository": map[string]any{"full_name": it.repo},
			})
		}
		total := max(reply.total, len(out))
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"total_count": total, "items": out}))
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
	return func(_ context.Context, connector string, _ int) ([]asset.ImageTagCandidate, error) {
		if connector != "conn-a" {
			return nil, errors.New("candidates asked for the wrong connector")
		}
		return cands, nil
	}
}

func installRepos(names ...string) []repo {
	out := make([]repo, 0, len(names))
	for _, n := range names {
		out = append(out, repo{FullName: n, Owner: repoOwner{appAccount: appAccount{Login: "example-corp", Type: "Organization"}}})
	}
	return out
}

func sha(prefix string) string { return prefix + strings.Repeat("0", 40-len(prefix)) }

func TestCollectImageCommits_Verdicts(t *testing.T) {
	noSearchSpacing(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	pushed := now.Add(-30 * 24 * time.Hour)
	before, after := pushed.Add(-48*time.Hour), pushed.Add(48*time.Hour)
	replies := map[string]searchReply{
		"abc1234": {items: []searchItem{{"example-corp/infra-tools", sha("abc1234"), before}}},
		// sha-<short> is searched by its hex.
		"abc5678": {items: []searchItem{{"example-corp/infra-tools", sha("abc5678"), before}}},
		"bbb2222": {items: []searchItem{{"example-corp/infra-tools", sha("bbb2222"), before},
			{"example-corp/other", sha("bbb2222f"), before}}},
		"ccc3333": {items: []searchItem{{"example-corp/infra-tools", sha("ccc3333"), after}}},
		// The lone hit is in a repository the installation does not list.
		"ddd4444": {items: []searchItem{{"example-corp/unlisted", sha("ddd4444"), before}}},
		// Two commits of one repository share the prefix: it names neither.
		"eee5555": {items: []searchItem{{"example-corp/infra-tools", sha("eee5555a"), before},
			{"example-corp/infra-tools", sha("eee5555b"), before}}},
		// More hits than the page returned.
		"ac10aaa": {items: []searchItem{{"example-corp/infra-tools", sha("ac10aaa"), before}}, total: 11},
	}
	var calls atomic.Int32
	srv := commitSearchServer(t, replies, &calls)
	c := newTestCollector(srv)
	cand := func(tag string) asset.ImageTagCandidate {
		return asset.ImageTagCandidate{ImageID: "image/sha256:" + tag, Path: "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app", Tag: tag, PushedAt: pushed}
	}
	c.SetImageTagCandidates(commitCandidates(cand("abc1234"), cand("sha-abc5678"), cand("bbb2222"), cand("ccc3333"),
		cand("ddd4444"), cand("fff6666"), cand("eee5555"), cand("ac10aaa"), cand("1234567")))

	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a",
		installRepos("example-corp/infra-tools", "example-corp/other"), false, now)

	verdicts := map[string]string{}
	for _, r := range rows {
		require.Equal(t, asset.TypeDeclaredImageCommit, r.Type)
		require.Equal(t, asset.ImageCommitID("conn-a", r.Metadata["target_id"]), r.ID)
		require.Equal(t, "conn-a", r.Metadata[asset.MetaImageCommitConnector])
		require.Equal(t, "2", r.Metadata[asset.MetaImageCommitRepos])
		verdicts[r.Metadata[asset.MetaImageCommitTag]] = r.Metadata[asset.MetaImageCommitVerdict]
	}
	require.Equal(t, map[string]string{
		"abc1234":     asset.ImageCommitMatch,
		"sha-abc5678": asset.ImageCommitMatch,
		"bbb2222":     asset.ImageCommitAmbiguous,
		"ccc3333":     asset.ImageCommitAfterPush,
		"ddd4444":     asset.ImageCommitAmbiguous,
		"fff6666":     asset.ImageCommitNoMatch,
		"eee5555":     asset.ImageCommitAmbiguous,
		"ac10aaa":     asset.ImageCommitAmbiguous,
	}, verdicts, "an all-digit tag is never searched")
	require.EqualValues(t, 8, calls.Load())

	match := rows[0]
	require.Equal(t, "example-corp/infra-tools", match.Metadata["repo"])
	require.Equal(t, "example-corp/infra-tools", match.Region)
	require.Equal(t, sha("abc1234"), match.Metadata[asset.MetaImageCommitSHA])
	require.Equal(t, before.Format(time.RFC3339), match.Metadata[asset.MetaImageCommitDate])
	for _, r := range rows {
		if r.Metadata[asset.MetaImageCommitVerdict] == asset.ImageCommitAmbiguous {
			require.Empty(t, r.Metadata["repo"], "an ambiguous tag names no repository")
		}
	}
}

// A rate limit stops the checks: the images not yet searched get no row, so
// they are not recorded as "no match". A tag GitHub refuses (a 422) skips that
// one tag only.
func TestCollectImageCommits_FailedSearches(t *testing.T) {
	noSearchSpacing(t)
	var calls atomic.Int32
	srv := commitSearchServer(t, map[string]searchReply{
		"abc1234": {items: []searchItem{{"example-corp/infra-tools", sha("abc1234"), time.Time{}}}},
		"bad1234": {status: http.StatusUnprocessableEntity},
		"bbb2222": {status: http.StatusForbidden, limited: true},
	}, &calls)
	c := newTestCollector(srv)
	img := func(tag string) asset.ImageTagCandidate {
		return asset.ImageTagCandidate{ImageID: "image/sha256:" + tag, Path: "ghcr.io/example-corp/app", Tag: tag}
	}
	c.SetImageTagCandidates(commitCandidates(img("bad1234"), img("abc1234"), img("bbb2222"), img("ccc3333")))
	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", installRepos("example-corp/infra-tools"), false, time.Now())
	require.Len(t, rows, 1)
	require.Equal(t, "image/sha256:abc1234", rows[0].Metadata["target_id"])
	require.Equal(t, asset.ImageCommitMatch, rows[0].Metadata[asset.MetaImageCommitVerdict],
		"an unknown push time cannot refute the commit")
	require.EqualValues(t, 3, calls.Load(), "nothing is searched after the rate limit")
}

// A 403 that is no rate limit is the token refused the search: every later
// tag would be refused too, so the checks stop instead of skipping tag by tag.
func TestCollectImageCommits_RefusedTokenStopsTheChecks(t *testing.T) {
	noSearchSpacing(t)
	var calls atomic.Int32
	srv := commitSearchServer(t, map[string]searchReply{
		"abc1234": {status: http.StatusForbidden},
		"bbb2222": {items: []searchItem{{"example-corp/app", sha("bbb2222"), time.Time{}}}},
	}, &calls)
	c := newTestCollector(srv)
	c.SetImageTagCandidates(commitCandidates(
		asset.ImageTagCandidate{ImageID: "image/a", Path: "ghcr.io/example-corp/app", Tag: "abc1234"},
		asset.ImageTagCandidate{ImageID: "image/b", Path: "ghcr.io/example-corp/app", Tag: "bbb2222"},
	))
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", installRepos("example-corp/app"), false, time.Now()))
	require.EqualValues(t, 1, calls.Load())
}

// A miss records the push time it was judged against; with none, the row
// carries none, which the candidate read re-checks after a day.
func TestCollectImageCommits_MissRecordsThePushTime(t *testing.T) {
	noSearchSpacing(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	srv := commitSearchServer(t, nil, &calls)
	c := newTestCollector(srv)
	pushed := now.Add(-48 * time.Hour)
	c.SetImageTagCandidates(commitCandidates(
		asset.ImageTagCandidate{ImageID: "image/dated", Path: "ghcr.io/example-corp/app", Tag: "abc1234", PushedAt: pushed},
		asset.ImageTagCandidate{ImageID: "image/undated", Path: "ghcr.io/example-corp/app", Tag: "bbb2222"},
	))
	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", installRepos("example-corp/app"), false, now)
	require.Len(t, rows, 2)
	require.Equal(t, pushed.Format(time.RFC3339), rows[0].Metadata[asset.MetaPushedAt])
	_, has := rows[1].Metadata[asset.MetaPushedAt]
	require.False(t, has)
	require.Equal(t, asset.ImageCommitNoMatch, rows[1].Metadata[asset.MetaImageCommitVerdict])
}

// A miss on an image pushed in the last six hours is not recorded: commit
// search may not have indexed its commit yet. A match is.
func TestCollectImageCommits_RecentPushMissIsNotRecorded(t *testing.T) {
	noSearchSpacing(t)
	now := time.Now()
	var calls atomic.Int32
	srv := commitSearchServer(t, map[string]searchReply{
		"abc1234": {items: []searchItem{{"example-corp/app", sha("abc1234"), now.Add(-2 * time.Hour)}}},
	}, &calls)
	c := newTestCollector(srv)
	c.SetImageTagCandidates(commitCandidates(
		asset.ImageTagCandidate{ImageID: "image/a", Path: "ghcr.io/example-corp/app", Tag: "abc1234", PushedAt: now.Add(-time.Hour)},
		asset.ImageTagCandidate{ImageID: "image/b", Path: "ghcr.io/example-corp/app", Tag: "fff1234", PushedAt: now.Add(-time.Hour)},
		asset.ImageTagCandidate{ImageID: "image/c", Path: "ghcr.io/example-corp/app", Tag: "eee1234", PushedAt: now.Add(-7 * time.Hour)},
	))
	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", installRepos("example-corp/app"), false, now)
	got := map[string]string{}
	for _, r := range rows {
		got[r.Metadata["target_id"]] = r.Metadata[asset.MetaImageCommitVerdict]
	}
	require.Equal(t, map[string]string{"image/a": asset.ImageCommitMatch, "image/c": asset.ImageCommitNoMatch}, got)
}

// Nothing is checked when the repository listing is partial (a repository
// missing from it would make an ambiguous prefix look unique), when the
// connector has no id to key its checks by, when unwired, or when the
// candidates cannot be read.
func TestCollectImageCommits_NothingChecked(t *testing.T) {
	var calls atomic.Int32
	srv := commitSearchServer(t, map[string]searchReply{
		"abc1234": {items: []searchItem{{"example-corp/a", sha("abc1234"), time.Time{}}}},
	}, &calls)
	c := newTestCollector(srv)
	repos := installRepos("example-corp/a")
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", repos, false, time.Now()), "unwired")
	c.SetImageTagCandidates(commitCandidates(asset.ImageTagCandidate{ImageID: "image/a", Path: "ghcr.io/example-corp/a", Tag: "abc1234"}))
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", repos, true, time.Now()), "partial listing")
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", "", repos, false, time.Now()), "no connector id")
	c.SetImageTagCandidates(func(context.Context, string, int) ([]asset.ImageTagCandidate, error) {
		return nil, errors.New("clickhouse down")
	})
	require.Empty(t, c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a", repos, false, time.Now()))
	require.Zero(t, calls.Load())
}

func TestCommitPrefix(t *testing.T) {
	for tag, want := range map[string]string{
		"c0ffee1": "c0ffee1", "0123abc": "0123abc", strings.Repeat("a1", 20): strings.Repeat("a1", 20),
		"sha-c0ffee1": "c0ffee1", "sha-0123abcdef": "0123abcdef",
		"abc123": "", "1234567": "", "sha-1234567": "", "20240611": "", strings.Repeat("a", 41): "",
		"ABC1234": "", "v1.2.3": "", "latest": "", "": "", "abc1234-dirty": "", "sha-": "", "sha256-abc1234": "",
		// A CI build that pushes to a registry stamps the commit after a
		// version, git describe's count, or a branch name.
		"2.0.0-c0ffee1": "c0ffee1", "v1.2.3-c0ffee1": "c0ffee1", "1.2.3-rc.1-c0ffee1": "c0ffee1",
		"v1.2.3-4-gabc1234": "abc1234", "main-abc1234": "abc1234", "release_abc1234": "abc1234",
		"feature-x-0123abcdef": "0123abcdef", "1.2.3-1234567": "", "build-20240611": "", "1.2.3": "",
		"sha256-abc1234def": "", "1.2.3-abc1234-dirty": "",
		// A monorepo build stamps the full commit first and the image after
		// it; only a full SHA counts in that place.
		"c2cd4f9fa09437cfc9c0557622ea969b1822da67-ai-gateway": "c2cd4f9fa09437cfc9c0557622ea969b1822da67",
		"c2cd4f9fa09437cfc9c0557622ea969b1822da67_web.2":      "c2cd4f9fa09437cfc9c0557622ea969b1822da67",
		"c2cd4f9fa09437cfc9c0557622ea969b1822da6-web":         "", strings.Repeat("1", 40) + "-web": "",
		"C2CD4F9FA09437CFC9C0557622EA969B1822DA67-web": "", "c2cd4f9fa09437cfc9c0557622ea969b1822da67-": "",
	} {
		got, ok := asset.CommitPrefix(tag)
		require.Equal(t, want, got, tag)
		require.Equal(t, want != "", ok, tag)
		require.Equal(t, want != "", asset.CommitShapedTag(tag), tag)
	}
}
