package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// bigAdvisory is a distro record shaped like the Ubuntu kernel ones that ran
// the worker out of memory: an entry per name, each listing many versions
// ("<name>-<j>", never a version the tests ask about).
func bigAdvisory(t *testing.T, id string, names []string, versions int) string {
	t.Helper()
	type pkg struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	type aff struct {
		Package  pkg      `json:"package"`
		Versions []string `json:"versions"`
	}
	rec := struct {
		ID       string   `json:"id"`
		Upstream []string `json:"upstream"`
		Affected []aff    `json:"affected"`
	}{ID: id, Upstream: []string{"CVE-2026-" + strings.TrimPrefix(id, "UBUNTU-CVE-")}}
	for _, name := range names {
		a := aff{Package: pkg{Ecosystem: "Ubuntu:22.04:LTS", Name: name}}
		for j := range versions {
			a.Versions = append(a.Versions, fmt.Sprintf("%s-%d", name, j))
		}
		rec.Affected = append(rec.Affected, a)
	}
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	return string(raw)
}

// fetchCounter counts /v1/vulns fetches per advisory id.
type fetchCounter struct {
	mu    sync.Mutex
	byID  map[string]int
	total int
}

func (f *fetchCounter) wrap(srv *httptest.Server) {
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			f.mu.Lock()
			f.byID[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]++
			f.total++
			f.mu.Unlock()
		}
		inner.ServeHTTP(w, r)
	})
}

// take returns the fetches since the last take.
func (f *fetchCounter) take() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.total
	f.total = 0
	return n
}

func names(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%03d", prefix, i)
	}
	return out
}

// A pass over many large advisories holds one part at a time: the advisories
// decoded for a part are at most its advisory budget, the next part's fetches
// start only after the previous part was handed on (so it can be dropped),
// and each kept advisory carries only entries of packages the pass asked
// about.
func TestQueryEach_BoundsEachPart(t *testing.T) {
	const (
		packages   = 40
		perPackage = 12
		advisories = 60
		budget     = 30
	)
	recordNames := names("pkg", 200)
	f := &fakeOSV{vulnsByPkg: map[string][]string{}, records: map[string]string{}}
	for a := range advisories {
		id := fmt.Sprintf("UBUNTU-CVE-%04d", a)
		f.records[id] = bigAdvisory(t, id, recordNames, 50)
	}
	var pkgs []Package
	asked := map[string]bool{}
	for i := range packages {
		p := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: recordNames[i], Version: "7"}
		pkgs = append(pkgs, p)
		asked[p.Name] = true
		key := p.Ecosystem + "/" + p.Name + "@" + p.Version
		for k := range perPackage {
			f.vulnsByPkg[key] = append(f.vulnsByPkg[key], fmt.Sprintf("UBUNTU-CVE-%04d", (i+k)%advisories))
		}
	}
	srv := f.server(t)
	fetches := &fetchCounter{byID: map[string]int{}}
	fetches.wrap(srv)
	c := newTestClient(srv)
	c.partAdvisories, c.cacheBytes = budget, 0

	seen := map[Package]int{}
	parts := 0
	err := c.QueryEach(context.Background(), pkgs, func(part Part) error {
		parts++
		require.LessOrEqual(t, fetches.take(), budget, "a part decodes at most its advisory budget")
		require.Empty(t, part.Incomplete)
		ids := map[string]bool{}
		for _, p := range part.Packages {
			seen[p]++
			for _, v := range part.Affected[p] {
				ids[v.ID] = true
			}
		}
		require.LessOrEqual(t, len(ids), budget)
		for p, vulns := range part.Affected {
			require.Len(t, vulns, perPackage, p)
			for _, v := range vulns {
				require.NotEmpty(t, v.affected)
				require.Less(t, len(v.affected), len(recordNames), "%s is trimmed", v.ID)
				for _, a := range v.affected {
					require.True(t, asked[a.Package.Name], "%s keeps %s's entry, which the pass never asked about", v.ID, a.Package.Name)
				}
				require.Equal(t, []string{"CVE-2026-" + strings.TrimPrefix(v.ID, "UBUNTU-CVE-")}, v.CheckIDs(p))
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, parts, 1, "the pass is split")
	require.Len(t, seen, packages)
	for p, n := range seen {
		require.Equal(t, 1, n, "%v is answered in exactly one part", p)
	}
}

// Kernel sources share nearly all their advisories (linux and linux-aws on
// 22.04 share 10,132 of ~10.5k). Packages sharing advisories land in one
// part, and an advisory a later part needs again comes from the cache: each
// is fetched once. Without room in the cache the answers are the same, only
// fetched again.
func TestQueryEach_SharedAdvisoriesFetchedOnce(t *testing.T) {
	kernels := []string{"linux", "linux-aws", "linux-gcp"}
	f := &fakeOSV{vulnsByPkg: map[string][]string{}, records: map[string]string{}}
	idsFor := func(from, to int) []string {
		var ids []string
		for i := from; i < to; i++ {
			ids = append(ids, fmt.Sprintf("UBUNTU-CVE-%04d", i))
		}
		return ids
	}
	for i := range 210 {
		id := fmt.Sprintf("UBUNTU-CVE-%04d", i)
		f.records[id] = bigAdvisory(t, id, slices.Concat(kernels, names("noise", 40)), 40)
	}
	pkgs := []Package{
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux", Version: "5.15.0-100.110"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux-aws", Version: "5.15.0-1050.55"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux-gcp", Version: "5.15.0-1040.48"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl", Version: "3.0.2-0ubuntu1.10"},
	}
	ranges := [][2]int{{0, 100}, {5, 105}, {10, 110}, {200, 210}}
	for i, p := range pkgs {
		f.vulnsByPkg[p.Ecosystem+"/"+p.Name+"@"+p.Version] = idsFor(ranges[i][0], ranges[i][1])
	}

	for _, tc := range []struct {
		name      string
		cache     int64
		fetchOnce bool
	}{
		{"cache holds the shared advisories", maxCacheBytes, true},
		{"no cache room: fetched again, same answer", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := f.server(t)
			fetches := &fetchCounter{byID: map[string]int{}}
			fetches.wrap(srv)
			c := newTestClient(srv)
			c.partAdvisories, c.cacheBytes = 105, tc.cache // linux-gcp opens a second part

			parts := 0
			got := map[Package]int{}
			err := c.QueryEach(context.Background(), pkgs, func(part Part) error {
				parts++
				require.Empty(t, part.Incomplete)
				for p, vulns := range part.Affected {
					got[p] = len(vulns)
				}
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, 3, parts, "linux+linux-aws, linux-gcp, openssl")
			for i, p := range pkgs {
				require.Equal(t, ranges[i][1]-ranges[i][0], got[p], p.Name)
			}
			require.Len(t, fetches.byID, 120, "every advisory is read")
			refetched := 0
			for _, n := range fetches.byID {
				refetched += n - 1
			}
			if tc.fetchOnce {
				require.Zero(t, refetched, "each advisory is fetched once")
			} else {
				require.Positive(t, refetched)
			}
		})
	}
}

// A RHEL 9 package queried by the bare family gets advisories for other
// streams back. Trimmed, such an advisory keeps no entry, which is not a
// record listing no package: the package is complete and clean.
func TestQueryEach_OtherStreamsOnlyIsCleanNotIncomplete(t *testing.T) {
	rec := `{"id":"RHSA-2020:0001","affected":[
		{"package":{"ecosystem":"Red Hat:enterprise_linux:7::server","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.0.2k-20.el7"}]}]},
		{"package":{"ecosystem":"Red Hat:enterprise_linux:8::baseos","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.1.1g-11.el8"}]}]}]}`
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"Red Hat/openssl@1:3.0.7-24.el9": {"RHSA-2020:0001"}},
		records:    map[string]string{"RHSA-2020:0001": rec},
	}
	p := Package{Ecosystem: "Red Hat:9", Name: "openssl", Version: "1:3.0.7-24.el9"}
	got, incomplete, err := newTestClient(f.server(t)).Query(context.Background(), []Package{p})
	require.NoError(t, err)
	require.Empty(t, incomplete, "an advisory for other streams is read in full")
	require.Empty(t, got[p], "and does not affect RHEL 9")
}

// A kernel source names more than 10,000 advisories; its list must drain to
// the end, not stop at a page cap and leave the kernel partial every run.
func TestQueryIDs_KernelSizedPackageCompletes(t *testing.T) {
	const total, page = 10500, 1000
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []batchQuery `json:"queries"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Len(t, body.Queries, 1)
		from := 0
		if tok := body.Queries[0].PageToken; tok != "" {
			var err error
			from, err = strconv.Atoi(tok)
			require.NoError(t, err)
		}
		to := min(from+page, total)
		var res batchResult
		for i := from; i < to; i++ {
			res.Vulns = append(res.Vulns, struct {
				ID string `json:"id"`
			}{ID: fmt.Sprintf("UBUNTU-CVE-%05d", i)})
		}
		if to < total {
			res.NextPageToken = strconv.Itoa(to)
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"results": []batchResult{res}}))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux-aws", Version: "5.15.0-1050.55"}
	ids, partial, err := newTestClient(srv).queryIDs(context.Background(), []Package{p})
	require.NoError(t, err)
	require.Empty(t, partial, "a kernel-sized advisory list is read in full")
	require.Len(t, ids[p], total)
}

// A part whose every fetch failed degrades like a single failure: its packages
// are incomplete, and the pass still answers the rest. Only a pass with no
// successful fetch at all fails (TestQuery_AllHydrateFailuresError).
func TestQueryEach_FailedPartIsIncompleteNotFatal(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-missing"}, "npm/b@1.0.0": {"GHSA-ok"}},
		records:    map[string]string{"GHSA-ok": `{"id":"GHSA-ok"}`},
	}
	c := newTestClient(f.server(t))
	c.partAdvisories = 1
	a, b := Package{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, Package{Ecosystem: "npm", Name: "b", Version: "1.0.0"}
	got, incomplete, err := c.Query(context.Background(), []Package{a, b})
	require.NoError(t, err)
	require.True(t, incomplete[a], "a's advisory was not read")
	require.False(t, incomplete[b])
	require.Len(t, got[b], 1)
}

// A part's error stops the pass and is returned; later parts are not fetched.
func TestQueryEach_CallbackErrorStops(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-a"}, "npm/b@1.0.0": {"GHSA-b"}},
		records:    map[string]string{"GHSA-a": `{"id":"GHSA-a"}`, "GHSA-b": `{"id":"GHSA-b"}`},
	}
	c := newTestClient(f.server(t))
	c.partAdvisories = 1
	boom := fmt.Errorf("record failed")
	calls := 0
	err := c.QueryEach(context.Background(), []Package{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, {Ecosystem: "npm", Name: "b", Version: "1.0.0"},
	}, func(Part) error {
		calls++
		return boom
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, 1, calls)
}
