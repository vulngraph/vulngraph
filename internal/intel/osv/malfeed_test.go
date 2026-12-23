package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// fakeGitHub serves the endpoints MalFeedClient calls: HEAD commit, a single
// commit's date+files, the paginated commits-list, and raw content — enough
// to drive FetchSince end-to-end against a scripted repo history without
// touching the real network.
type fakeGitHub struct {
	headSHA string
	// commits maps sha -> its date+files, for both the per-commit lookup
	// (commitDate/commitFiles) and the listing endpoint's filter/sort.
	commits map[string]commitFixture
	// raw maps "sha/path" to the raw file content served for it.
	raw map[string]string
	// rawStatus maps a path to a non-200 status served for it, with rawHeader
	// on the response.
	rawStatus map[string]int
	// apiStatus, when set, answers single-commit lookups (only those of
	// apiStatusRef, when that is set) with this status and rawHeader instead.
	apiStatus    int
	apiStatusRef string
	// listStatus, when set, answers the commits listing with this status and
	// rawHeader.
	listStatus int
	// rawContentType, when set, is the Content-Type of every served raw file.
	rawContentType string
	// rawTruncated lists paths whose body is cut short of its Content-Length.
	rawTruncated map[string]bool
	rawHeader    http.Header
}

type commitFixture struct {
	Date  time.Time
	Files []compareFileFixture
}

type compareFileFixture struct {
	Filename string
	Status   string
	Previous string // previous_filename of a rename
}

func (f *fakeGitHub) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	// Listing endpoint: GET /repos/.../commits?path=...&since=...&per_page=...&page=...
	mux.HandleFunc("GET /repos/ossf/malicious-packages/commits", func(w http.ResponseWriter, r *http.Request) {
		if f.listStatus != 0 {
			for k, v := range f.rawHeader {
				w.Header()[k] = v
			}
			w.WriteHeader(f.listStatus)
			return
		}
		sinceStr := r.URL.Query().Get("since")
		since, err := time.Parse(time.RFC3339, sinceStr)
		require.NoError(t, err)
		perPage := 100
		page := 1
		if v := r.URL.Query().Get("per_page"); v != "" {
			fmt.Sscanf(v, "%d", &perPage)
		}
		if v := r.URL.Query().Get("page"); v != "" {
			fmt.Sscanf(v, "%d", &page)
		}

		type shaDate struct {
			sha  string
			date time.Time
		}
		var matched []shaDate
		for sha, cf := range f.commits {
			if cf.Date.After(since) {
				matched = append(matched, shaDate{sha, cf.Date})
			}
		}
		sort.Slice(matched, func(i, j int) bool { return matched[i].date.After(matched[j].date) }) // newest first, matches real API

		start := (page - 1) * perPage
		end := start + perPage
		if start > len(matched) {
			start = len(matched)
		}
		if end > len(matched) {
			end = len(matched)
		}
		pageSlice := matched[start:end]

		body := []map[string]string{}
		for _, sd := range pageSlice {
			body = append(body, map[string]string{"sha": sd.sha})
		}
		_ = json.NewEncoder(w).Encode(body)
	})

	// Single commit / HEAD lookup: GET /repos/.../commits/{ref}[?filepage=N].
	// filepage simulates GitHub's real per-commit file-list pagination (which
	// this fixture cannot express via a page-size fixture field cleanly, so
	// it hardcodes the real 300-per-page boundary — the exact value that
	// matters, since that's GitHub's actual ceiling this test exists to
	// exercise pagination past).
	const realGitHubFilesPerPage = 300
	mux.HandleFunc("GET /repos/ossf/malicious-packages/commits/{ref}", func(w http.ResponseWriter, r *http.Request) {
		ref := r.PathValue("ref")
		if f.apiStatus != 0 && (f.apiStatusRef == "" || f.apiStatusRef == ref) {
			for k, v := range f.rawHeader {
				w.Header()[k] = v
			}
			w.WriteHeader(f.apiStatus)
			return
		}
		if ref == "main" {
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": f.headSHA})
			return
		}
		cf, ok := f.commits[ref]
		if !ok {
			http.NotFound(w, r)
			return
		}
		filePage := 1
		if v := r.URL.Query().Get("filepage"); v != "" {
			fmt.Sscanf(v, "%d", &filePage)
		}
		start := (filePage - 1) * realGitHubFilesPerPage
		end := start + realGitHubFilesPerPage
		if start > len(cf.Files) {
			start = len(cf.Files)
		}
		if end > len(cf.Files) {
			end = len(cf.Files)
		}
		if end < len(cf.Files) {
			// Absolute URL, matching real GitHub's Link header shape — the
			// client re-issues this exact URL on its next iteration, and it
			// must round-trip back through rewriteHostTransport the same way
			// the initial request did.
			w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com%s?filepage=%d>; rel="next"`, r.URL.Path, filePage+1))
		}
		var body struct {
			Commit struct {
				Committer struct {
					Date time.Time `json:"date"`
				} `json:"committer"`
			} `json:"commit"`
			Files []map[string]string `json:"files"`
		}
		body.Commit.Committer.Date = cf.Date
		for _, cff := range cf.Files[start:end] {
			file := map[string]string{"filename": cff.Filename, "status": cff.Status}
			if cff.Previous != "" {
				file["previous_filename"] = cff.Previous
			}
			body.Files = append(body.Files, file)
		}
		_ = json.NewEncoder(w).Encode(body)
	})

	mux.HandleFunc("/ossf/malicious-packages/", func(w http.ResponseWriter, r *http.Request) {
		// raw.githubusercontent.com path shape: /owner/repo/sha/path. f.raw is
		// keyed by PATH ONLY (not sha/path): a file added at one commit is
		// still fetchable, byte-identical, at any LATER commit pinned by
		// fetchRecord — exactly like the real repo — so the fixture doesn't
		// need one raw entry per (introducing-sha, later-pin-sha) pair.
		path := r.URL.Path[len("/ossf/malicious-packages/"):]
		if i := strings.IndexByte(path, '/'); i >= 0 {
			path = path[i+1:] // strip the leading sha segment
		}
		if f.rawTruncated[path] {
			w.Header().Set("Content-Length", "500")
			fmt.Fprint(w, `{"id": "MAL-2026-1`)
			return
		}
		if status, ok := f.rawStatus[path]; ok {
			for k, v := range f.rawHeader {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			return
		}
		content, ok := f.raw[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if f.rawContentType != "" {
			w.Header().Set("Content-Type", f.rawContentType)
		}
		fmt.Fprint(w, content)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// newTestMalFeedClient points a client at the fake server for BOTH the
// api.github.com and raw.githubusercontent.com hosts it needs, by overriding
// the URLs built from malFeedOwner/malFeedRepo constants — done here via a
// client whose http.Client transport rewrites those two real hosts to the
// fake server, since MalFeedClient hardcodes the real hostnames (mirrors
// production exactly; only the transport is swapped in tests, the same way
// osv_test.go's newTestClient swaps baseURL — this package's OSV Client has a
// baseURL field to override, MalFeedClient does not because it targets two
// distinct real hosts, not one, so a transport-level redirect is the
// equivalent seam).
func newTestMalFeedClient(t *testing.T, srv *httptest.Server) *MalFeedClient {
	t.Helper()
	c := NewMalFeedClient("")
	c.client = &http.Client{Transport: rewriteHostTransport{
		to: srv.URL,
		from: map[string]bool{
			"api.github.com":            true,
			"raw.githubusercontent.com": true,
		},
	}}
	return c
}

// rewriteHostTransport redirects requests to any host in `from` to `to`,
// preserving path/query — a test-only seam so MalFeedClient's real,
// hardcoded external hostnames can be exercised against a local fixture
// server without changing production code shape.
type rewriteHostTransport struct {
	to   string
	from map[string]bool
}

func (t rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.from[req.URL.Host] {
		return http.DefaultTransport.RoundTrip(req)
	}
	newURL := t.to + req.URL.Path
	if req.URL.RawQuery != "" {
		newURL += "?" + req.URL.RawQuery
	}
	newReq, err := http.NewRequestWithContext(req.Context(), req.Method, newURL, req.Body)
	if err != nil {
		return nil, err
	}
	newReq.Header = req.Header
	return http.DefaultTransport.RoundTrip(newReq)
}

const keyvMalRecord = `{
	"id": "MAL-2026-11524",
	"summary": "Malicious code in keyv (npm)",
	"details": "trojanized preinstall hook",
	"affected": [{
		"package": {"ecosystem": "npm", "name": "keyv"},
		"versions": ["6.0.0"]
	}]
}`

const cacheableMalRecord = `{
	"id": "MAL-2026-11963",
	"summary": "Malicious code in cacheable (npm)",
	"affected": [{
		"package": {"ecosystem": "npm", "name": "cacheable"},
		"versions": ["2.5.1", "2.5.2"]
	}]
}`

var t0 = time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

func TestMalFeedClient_FetchSince_ColdStartSeedsWatermarkNoBackfill(t *testing.T) {
	gh := &fakeGitHub{headSHA: "head1"}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, _, err := c.FetchSince(context.Background(), "")
	require.NoError(t, err)
	require.Empty(t, records, "cold start must not backfill — the daily refresh_osv sweep already covers existing MAL-* advisories")
	require.Equal(t, "head1", head)
}

func TestMalFeedClient_FetchSince_NoChangeIsNoop(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{"old": {Date: t0}},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, _, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Empty(t, records)
	require.Equal(t, "old", head, "no new commits under osv/malicious/ since the watermark — watermark stays put")
}

func TestMalFeedClient_FetchSince_FetchesNewRecordsOnly(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"c1": {Date: t0.Add(1 * time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
			}},
			"head2": {Date: t0.Add(2 * time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/cacheable/MAL-2026-11963.json", Status: "added"},
				{Filename: "osv/malicious/README.md", Status: "modified"},                  // not a record path — skipped
				{Filename: "osv/malicious/npm/old-pkg/MAL-2020-1.json", Status: "removed"}, // removed — skipped
			}},
		},
		raw: map[string]string{
			"osv/malicious/npm/keyv/MAL-2026-11524.json":      keyvMalRecord,
			"osv/malicious/npm/cacheable/MAL-2026-11963.json": cacheableMalRecord,
		},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, _, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, "head2", head, "watermark advances to the newest (last-processed) commit")
	require.Len(t, records, 2)

	byID := map[string]MalRecord{}
	for _, r := range records {
		byID[r.Vuln.ID] = r
	}
	keyv, ok := byID["MAL-2026-11524"]
	require.True(t, ok)
	require.Equal(t, finding.SeverityCritical, keyv.Vuln.Severity, "every malicious/ record is critical by construction")
	require.Equal(t, []Package{{Ecosystem: "npm", Name: "keyv", Version: "6.0.0"}}, keyv.Affected)

	cacheable, ok := byID["MAL-2026-11963"]
	require.True(t, ok)
	require.ElementsMatch(t, []Package{
		{Ecosystem: "npm", Name: "cacheable", Version: "2.5.1"},
		{Ecosystem: "npm", Name: "cacheable", Version: "2.5.2"},
	}, cacheable.Affected)
}

// A record that can never decode must not hold the watermark: every hourly
// retry would fail on the same file and re-spend the GitHub quota.
func TestMalFeedClient_FetchSince_BadRecordsAreSkippedAndWatermarkAdvances(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"head3": {Date: t0.Add(1 * time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
				{Filename: "osv/malicious/npm/corrupt/MAL-2026-9999.json", Status: "added"},
				{Filename: "osv/malicious/npm/noid/MAL-2026-9998.json", Status: "added"},
				{Filename: "osv/malicious/npm/notmal/MAL-2026-9997.json", Status: "added"},
			}},
		},
		raw: map[string]string{
			"osv/malicious/npm/keyv/MAL-2026-11524.json":   keyvMalRecord,
			"osv/malicious/npm/corrupt/MAL-2026-9999.json": `{not valid json`,
			"osv/malicious/npm/noid/MAL-2026-9998.json":    `{"summary": "no id"}`,
			"osv/malicious/npm/notmal/MAL-2026-9997.json":  `{"id": "GHSA-xxxx-yyyy-zzzz"}`,
		},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, skipped, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, "head3", head, "the watermark must advance past files that can never decode")
	require.Len(t, records, 1)
	require.Equal(t, "MAL-2026-11524", records[0].Vuln.ID, "the good record is still returned")
	require.Equal(t, []MalSkip{
		{Path: "osv/malicious/npm/corrupt/MAL-2026-9999.json", Reason: MalSkipInvalid},
		{Path: "osv/malicious/npm/noid/MAL-2026-9998.json", Reason: MalSkipInvalid},
		{Path: "osv/malicious/npm/notmal/MAL-2026-9997.json", Reason: MalSkipInvalid},
	}, skipped)
}

// A file added by one commit and removed by a later one in the same batch is
// fetched at the pinned (last) commit, where it no longer exists.
func TestMalFeedClient_FetchSince_AddedThenRemovedInBatchIsSkipped(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"c1": {Date: t0.Add(1 * time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
				{Filename: "osv/malicious/npm/cacheable/MAL-2026-11963.json", Status: "added"},
			}},
			"c2": {Date: t0.Add(2 * time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "removed"},
			}},
		},
		raw: map[string]string{"osv/malicious/npm/cacheable/MAL-2026-11963.json": cacheableMalRecord},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, skipped, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, "c2", head)
	require.Len(t, records, 1)
	require.Equal(t, "MAL-2026-11963", records[0].Vuln.ID)
	require.Equal(t, []MalSkip{{Path: "osv/malicious/npm/keyv/MAL-2026-11524.json", Reason: MalSkipNotFound}}, skipped)
}

// Anything that might succeed on a retry fails the run and keeps the watermark.
func TestMalFeedClient_FetchSince_TransientFailuresFailTheRun(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		header http.Header
	}{
		"500":                      {status: http.StatusInternalServerError},
		"503":                      {status: http.StatusServiceUnavailable},
		"403 without limit header": {status: http.StatusForbidden},
		"429 without limit header": {status: http.StatusTooManyRequests},
		"403 with quota remaining": {status: http.StatusForbidden, header: http.Header{"X-Ratelimit-Remaining": {"12"}, "X-Ratelimit-Reset": {"1"}}},
	} {
		t.Run(name, func(t *testing.T) {
			gh := &fakeGitHub{
				commits: map[string]commitFixture{
					"old": {Date: t0},
					"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
						{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
						{Filename: "osv/malicious/npm/cacheable/MAL-2026-11963.json", Status: "added"},
					}},
				},
				raw:       map[string]string{"osv/malicious/npm/cacheable/MAL-2026-11963.json": cacheableMalRecord},
				rawStatus: map[string]int{"osv/malicious/npm/keyv/MAL-2026-11524.json": tc.status},
				rawHeader: tc.header,
			}
			c := newTestMalFeedClient(t, gh.server(t))

			records, head, skipped, err := c.FetchSince(context.Background(), "old")
			require.Error(t, err)
			var limited *RateLimitedError
			require.False(t, errors.As(err, &limited), "no reset time was given, so this is an ordinary failure")
			require.Equal(t, "old", head, "the watermark must not advance past an unread file")
			require.Empty(t, records)
			require.Empty(t, skipped)
		})
	}
}

// A file renamed away later in the batch is gone at the pinned commit too.
func TestMalFeedClient_FetchSince_RenamedAwayInBatchIsSkipped(t *testing.T) {
	const oldPath, newPath = "osv/malicious/npm/keyv/MAL-2026-11524.json", "osv/malicious/npm/keyv2/MAL-2026-11524.json"
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"c1":  {Date: t0.Add(1 * time.Hour), Files: []compareFileFixture{{Filename: oldPath, Status: "added"}}},
			"c2":  {Date: t0.Add(2 * time.Hour), Files: []compareFileFixture{{Filename: newPath, Status: "renamed", Previous: oldPath}}},
		},
		raw: map[string]string{newPath: keyvMalRecord},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, skipped, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, "c2", head)
	require.Len(t, records, 1)
	require.Equal(t, []MalSkip{{Path: oldPath, Reason: MalSkipNotFound}}, skipped)
}

// A 404 nothing in the batch explains (CDN lag on a fresh commit, a revoked
// token) may succeed on retry, so it fails the run.
func TestMalFeedClient_FetchSince_UnexplainedNotFoundFailsTheRun(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
				{Filename: "osv/malicious/npm/cacheable/MAL-2026-11963.json", Status: "added"},
			}},
		},
		raw: map[string]string{"osv/malicious/npm/cacheable/MAL-2026-11963.json": cacheableMalRecord},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, skipped, err := c.FetchSince(context.Background(), "old")
	require.Error(t, err)
	require.Equal(t, "old", head)
	require.Empty(t, records)
	require.Empty(t, skipped)
}

// An empty or non-JSON 200 (a proxy page, a cut-off response) is transient;
// only a JSON object that is not a MAL advisory is a permanent bad record.
func TestMalFeedClient_FetchSince_NonJSONBodyFailsTheRun(t *testing.T) {
	for name, tc := range map[string]struct{ body, contentType string }{
		"empty body":         {body: ""},
		"html body":          {body: "<html><body>blocked</body></html>"},
		"html content type":  {body: keyvMalRecord, contentType: "text/html; charset=utf-8"},
		"json array":         {body: `[{"id": "MAL-1"}]`},
		"whitespace only":    {body: " \n"},
		"plain text message": {body: "rate limited"},
	} {
		t.Run(name, func(t *testing.T) {
			gh := &fakeGitHub{
				commits: map[string]commitFixture{
					"old": {Date: t0},
					"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
						{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
					}},
				},
				raw:            map[string]string{"osv/malicious/npm/keyv/MAL-2026-11524.json": tc.body},
				rawContentType: tc.contentType,
			}
			c := newTestMalFeedClient(t, gh.server(t))

			_, head, skipped, err := c.FetchSince(context.Background(), "old")
			require.Error(t, err)
			require.Equal(t, "old", head)
			require.Empty(t, skipped)
		})
	}
}

// Every file of a multi-file batch being invalid points at a broken response
// path, so the run fails; one bad file among several is still just skipped.
func TestMalFeedClient_FetchSince_AllInvalidBatchFailsTheRun(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/a/MAL-2026-1.json", Status: "added"},
				{Filename: "osv/malicious/npm/b/MAL-2026-2.json", Status: "added"},
			}},
		},
		raw: map[string]string{
			"osv/malicious/npm/a/MAL-2026-1.json": `{"id": "GHSA-aaaa"}`,
			"osv/malicious/npm/b/MAL-2026-2.json": `{"summary": "no id"}`,
		},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	_, head, skipped, err := c.FetchSince(context.Background(), "old")
	require.Error(t, err)
	require.Equal(t, "old", head)
	require.Empty(t, skipped)
}

func TestMalFeedClient_FetchSince_RateLimitOnColdStartAndListing(t *testing.T) {
	header := http.Header{"Retry-After": {"60"}}
	for name, tc := range map[string]struct {
		gh   *fakeGitHub
		last string
	}{
		"head lookup": {
			gh:   &fakeGitHub{apiStatus: http.StatusTooManyRequests, apiStatusRef: "main", rawHeader: header},
			last: "",
		},
		"commit listing": {
			gh: &fakeGitHub{
				commits:    map[string]commitFixture{"old": {Date: t0}},
				listStatus: http.StatusForbidden,
				rawHeader:  http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)}},
			},
			last: "old",
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newTestMalFeedClient(t, tc.gh.server(t))
			_, _, _, err := c.FetchSince(context.Background(), tc.last)
			var limited *RateLimitedError
			require.ErrorAs(t, err, &limited)
		})
	}
}

// One file rate limited and another failing otherwise must still surface the
// rate limit, so the job snoozes instead of burning an attempt.
func TestMalFeedClient_FetchSince_MixedFailuresKeepRateLimitFindable(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/a/MAL-2026-1.json", Status: "added"},
				{Filename: "osv/malicious/npm/b/MAL-2026-2.json", Status: "added"},
				{Filename: "osv/malicious/npm/c/MAL-2026-3.json", Status: "added"},
			}},
		},
		rawStatus: map[string]int{
			"osv/malicious/npm/a/MAL-2026-1.json": http.StatusTooManyRequests,
			"osv/malicious/npm/b/MAL-2026-2.json": http.StatusInternalServerError,
			"osv/malicious/npm/c/MAL-2026-3.json": http.StatusBadGateway,
		},
		rawHeader: http.Header{"Retry-After": {"60"}},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	for range 20 { // goroutine completion order varies
		_, _, _, err := c.FetchSince(context.Background(), "old")
		var limited *RateLimitedError
		require.ErrorAs(t, err, &limited)
	}
}

// A body cut off mid-read is a transport failure, not a bad record: the file
// may be fine on the next attempt.
func TestMalFeedClient_FetchSince_TruncatedBodyFailsTheRun(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old": {Date: t0},
			"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
				{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
			}},
		},
		rawTruncated: map[string]bool{"osv/malicious/npm/keyv/MAL-2026-11524.json": true},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	_, head, skipped, err := c.FetchSince(context.Background(), "old")
	require.Error(t, err)
	require.Equal(t, "old", head)
	require.Empty(t, skipped)
}

func TestMalFeedClient_FetchSince_RateLimitOnCommitFilesReturnsTypedError(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old":  {Date: t0},
			"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"}}},
		},
		apiStatus:    http.StatusTooManyRequests,
		apiStatusRef: "head",
		rawHeader:    http.Header{"Retry-After": {"120"}},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	_, head, _, err := c.FetchSince(context.Background(), "old")
	var limited *RateLimitedError
	require.ErrorAs(t, err, &limited)
	require.Equal(t, "old", head)
}

func TestMalFeedClient_FetchSince_RateLimitReturnsTypedError(t *testing.T) {
	resetAt := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	for name, tc := range map[string]struct {
		status int
		header http.Header
		wantAt func(time.Time) bool
	}{
		"403 with reset header": {
			status: http.StatusForbidden,
			header: http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {strconv.FormatInt(resetAt.Unix(), 10)}},
			wantAt: func(got time.Time) bool { return got.Equal(resetAt) },
		},
		"429 with retry-after": {
			status: http.StatusTooManyRequests,
			header: http.Header{"Retry-After": {"600"}},
			wantAt: func(got time.Time) bool { return got.Sub(resetAt) < 5*time.Second && resetAt.Sub(got) < 5*time.Second },
		},
	} {
		t.Run(name, func(t *testing.T) {
			gh := &fakeGitHub{
				commits: map[string]commitFixture{
					"old": {Date: t0},
					"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{
						{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"},
					}},
				},
				rawStatus: map[string]int{"osv/malicious/npm/keyv/MAL-2026-11524.json": tc.status},
				rawHeader: tc.header,
			}
			c := newTestMalFeedClient(t, gh.server(t))

			_, head, _, err := c.FetchSince(context.Background(), "old")
			var limited *RateLimitedError
			require.ErrorAs(t, err, &limited)
			require.Equal(t, tc.status, limited.Status)
			require.True(t, tc.wantAt(limited.ResetAt), "reset time %s", limited.ResetAt)
			require.Equal(t, "old", head)
		})
	}
}

// The listing and per-commit calls spend the quota, so they report it too.
func TestMalFeedClient_FetchSince_RateLimitOnAPICallsReturnsTypedError(t *testing.T) {
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old":  {Date: t0},
			"head": {Date: t0.Add(time.Hour), Files: []compareFileFixture{{Filename: "osv/malicious/npm/keyv/MAL-2026-11524.json", Status: "added"}}},
		},
		apiStatus: http.StatusForbidden,
		rawHeader: http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)}},
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, _, _, err := c.FetchSince(context.Background(), "old")
	var limited *RateLimitedError
	require.ErrorAs(t, err, &limited)
	require.Empty(t, records)
}

func TestRateLimitResetAt(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for name, tc := range map[string]struct {
		header http.Header
		want   time.Time
		ok     bool
	}{
		"retry-after seconds":     {http.Header{"Retry-After": {"90"}}, now.Add(90 * time.Second), true},
		"exhausted with reset":    {http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"1000600"}}, time.Unix(1_000_600, 0), true},
		"quota remaining":         {http.Header{"X-Ratelimit-Remaining": {"3"}, "X-Ratelimit-Reset": {"1000600"}}, time.Time{}, false},
		"exhausted without reset": {http.Header{"X-Ratelimit-Remaining": {"0"}}, time.Time{}, false},
		"retry-after date form":   {http.Header{"Retry-After": {"Wed, 21 Oct 2026 07:28:00 GMT"}}, time.Time{}, false},
		"no headers":              {http.Header{}, time.Time{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := rateLimitResetAt(tc.header, now)
			require.Equal(t, tc.ok, ok)
			require.True(t, tc.want.Equal(got), "got %s want %s", got, tc.want)
		})
	}
}

func TestMalFeedClient_FetchSince_CommitDateErrorPropagates(t *testing.T) {
	gh := &fakeGitHub{commits: map[string]commitFixture{}} // "old" not found -> 404
	c := newTestMalFeedClient(t, gh.server(t))

	_, _, _, err := c.FetchSince(context.Background(), "old")
	require.Error(t, err)
}

// TestMalFeedClient_FetchSince_MaxCommitsPerRunCap_RemainderCaughtNextRun is
// the direct regression test for a bug: a capped run must
// return the SHA of the last commit it actually processed (not the newest
// commit found), so the remainder is still ahead of the watermark and a
// SECOND FetchSince call — simulating the next hourly run — reaches it,
// rather than the remainder being silently and permanently dropped.
func TestMalFeedClient_FetchSince_MaxCommitsPerRunCap_RemainderCaughtNextRun(t *testing.T) {
	total := malFeedMaxCommitsPerRun + 5
	commits := map[string]commitFixture{"old": {Date: t0}}
	raw := map[string]string{}
	var shas []string
	for i := 0; i < total; i++ {
		sha := fmt.Sprintf("c%d", i)
		shas = append(shas, sha)
		path := fmt.Sprintf("osv/malicious/npm/pkg%d/MAL-2026-%d.json", i, i)
		commits[sha] = commitFixture{
			Date:  t0.Add(time.Duration(i+1) * time.Hour),
			Files: []compareFileFixture{{Filename: path, Status: "added"}},
		}
		content := fmt.Sprintf(`{"id":"MAL-2026-%d","affected":[{"package":{"ecosystem":"npm","name":"pkg%d"},"versions":["1.0.0"]}]}`, i, i)
		raw[path] = content
	}
	gh := &fakeGitHub{commits: commits, raw: raw}
	c := newTestMalFeedClient(t, gh.server(t))

	// Run 1: capped at malFeedMaxCommitsPerRun (oldest-first), watermark must
	// be the cap-th commit, not the newest one found.
	records1, watermark1, _, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Len(t, records1, malFeedMaxCommitsPerRun, "must stop at the explicit per-run cap")
	require.Equal(t, shas[malFeedMaxCommitsPerRun-1], watermark1, "watermark must be the last commit actually processed, not the newest one found")

	// Run 2 ("next hour"): starting from run 1's watermark must reach the
	// remaining commits — the exact regression this test exists to pin.
	records2, watermark2, _, err := c.FetchSince(context.Background(), watermark1)
	require.NoError(t, err)
	require.Len(t, records2, 5, "the capped remainder must be caught on the next run, not lost")
	require.Equal(t, shas[total-1], watermark2)

	seen := map[string]bool{}
	for _, r := range append(records1, records2...) {
		seen[r.Vuln.ID] = true
	}
	require.Len(t, seen, total, "across both runs every record must be seen exactly once, none dropped")
}

// TestMalFeedClient_FetchSince_OneCommitTouchingManyFiles is the direct
// regression test for a design flaw in an earlier revision of
// this file: GitHub's compare API truncates its FILES array at 300 far
// sooner than its commits array (observed against the real repo: a few dozen
// commits was enough to hit the 300-file cap, since commits there average
// ~8 files each with occasional bulk-import commits touching far more) — a
// cap sized only against commit count did nothing to protect against that.
// This design instead fetches each commit's OWN file list individually, so
// one commit touching many files only risks that ONE commit's own list
// being incomplete (a categorically smaller blast radius), never an entire
// range. This test exercises a single commit with several files to confirm
// all of them are still collected correctly (no per-commit truncation
// simulated here — GitHub's own per-commit cap is a separate, external
// constraint this package can't control, same posture as the top-level doc
// comment takes toward it).
func TestMalFeedClient_FetchSince_OneCommitTouchingManyFiles(t *testing.T) {
	var files []compareFileFixture
	raw := map[string]string{}
	for i := 0; i < 50; i++ {
		path := fmt.Sprintf("osv/malicious/npm/bulkpkg%d/MAL-2026-%d.json", i, i)
		files = append(files, compareFileFixture{Filename: path, Status: "added"})
		raw[path] = fmt.Sprintf(`{"id":"MAL-2026-%d","affected":[{"package":{"ecosystem":"npm","name":"bulkpkg%d"},"versions":["1.0.0"]}]}`, i, i)
	}
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old":  {Date: t0},
			"bulk": {Date: t0.Add(1 * time.Hour), Files: files},
		},
		raw: raw,
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, _, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, "bulk", head)
	require.Len(t, records, 50, "a single bulk-import commit's files are all collected, not truncated by a cap sized against commit count")
}

// TestMalFeedClient_CommitFiles_FollowsPaginationBeyond300 is the direct
// regression test for a bug: GitHub truncates a single
// commit's file list at 300 and signals more via a `Link: rel="next"`
// response header, and a meaningful share of commits to the public
// osv/malicious tree exceed 300 files. A version of
// commitFiles that stopped at the first page silently dropped files on
// those commits. This drives a single commit with 350 files
// (past the real 300-per-page boundary the test server enforces) and
// confirms all 350 come back, not just the first 300.
func TestMalFeedClient_CommitFiles_FollowsPaginationBeyond300(t *testing.T) {
	var files []compareFileFixture
	raw := map[string]string{}
	for i := 0; i < 350; i++ {
		path := fmt.Sprintf("osv/malicious/npm/pkg%d/MAL-2026-%d.json", i, i)
		files = append(files, compareFileFixture{Filename: path, Status: "added"})
		raw[path] = fmt.Sprintf(`{"id":"MAL-2026-%d","affected":[{"package":{"ecosystem":"npm","name":"pkg%d"},"versions":["1.0.0"]}]}`, i, i)
	}
	gh := &fakeGitHub{
		commits: map[string]commitFixture{
			"old":  {Date: t0},
			"huge": {Date: t0.Add(1 * time.Hour), Files: files},
		},
		raw: raw,
	}
	c := newTestMalFeedClient(t, gh.server(t))

	records, head, _, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, "huge", head)
	require.Len(t, records, 350, "a commit's file list must paginate past GitHub's 300-file-per-page ceiling, not silently truncate at page 1")
}

// TestMalFeedClient_ListCommitsSince_MultiPagePagination is the direct
// regression test for the listing endpoint's own pagination, which no
// existing test exercised (the largest prior fixture stayed within a single
// 100-commit page). Drives 150 commits since the watermark — more than one
// page (malFeedListingPerPage=100) — and confirms the client walks page 2
// and finds all of them, in the correct oldest-first order for the
// per-run cap to slice correctly.
func TestMalFeedClient_ListCommitsSince_MultiPagePagination(t *testing.T) {
	const total = 150
	commits := map[string]commitFixture{"old": {Date: t0}}
	raw := map[string]string{}
	var shas []string
	for i := 0; i < total; i++ {
		sha := fmt.Sprintf("c%d", i)
		shas = append(shas, sha)
		path := fmt.Sprintf("osv/malicious/npm/pkg%d/MAL-2026-%d.json", i, i)
		commits[sha] = commitFixture{
			Date:  t0.Add(time.Duration(i+1) * time.Minute),
			Files: []compareFileFixture{{Filename: path, Status: "added"}},
		}
		raw[path] = fmt.Sprintf(`{"id":"MAL-2026-%d","affected":[{"package":{"ecosystem":"npm","name":"pkg%d"},"versions":["1.0.0"]}]}`, i, i)
	}
	gh := &fakeGitHub{commits: commits, raw: raw}
	c := newTestMalFeedClient(t, gh.server(t))

	// The per-run cap (malFeedMaxCommitsPerRun, currently well under 150)
	// means one FetchSince call won't drain all 150 — but the CAP applied
	// must be against the FULL, correctly-multi-page-enumerated, oldest-first
	// list, not just whatever page 1 alone contained. Confirm the watermark
	// after one run is the cap-th OLDEST commit (shas[cap-1]), which can only
	// be correct if pagination walked far enough to know the true oldest
	// slice — page 1 alone (the 100 newest) would put the cap-th oldest
	// commit on page 2, out of a single-page implementation's reach entirely.
	_, watermark, _, err := c.FetchSince(context.Background(), "old")
	require.NoError(t, err)
	require.Equal(t, shas[malFeedMaxCommitsPerRun-1], watermark,
		"the cap must apply against the full multi-page-enumerated oldest-first list, not just the first page")
}
