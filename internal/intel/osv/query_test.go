package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fetchCounter counts /v1/vulns fetches per advisory id.
type fetchCounter struct {
	mu   sync.Mutex
	byID map[string]int
	all  atomic.Int64
}

func countFetches(srv *httptest.Server) *fetchCounter {
	f := &fetchCounter{byID: map[string]int{}}
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			f.mu.Lock()
			f.byID[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]++
			f.mu.Unlock()
			f.all.Add(1)
		}
		inner.ServeHTTP(w, r)
	})
	return f
}

// collect runs QueryEach and returns its answers in the order fn saw them.
func collect(t *testing.T, c *Client, ctx context.Context, pkgs []Package, readBy time.Time) ([]Answer, error) {
	t.Helper()
	var got []Answer
	err := c.QueryEach(ctx, pkgs, readBy, func(a Answer) error {
		got = append(got, a)
		return nil
	})
	return got, err
}

// kernelFleet is the reviewer's measured fleet: six kernel sources whose
// advisory lists are kernel-sized (10-13k each) and overlap across flavours
// and releases (~25k distinct in all), plus two small packages.
func kernelFleet() (map[string][]string, []Package) {
	ids := func(prefix string, from, to int) []string {
		out := make([]string, 0, to-from)
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf("%s-%05d", prefix, i))
		}
		return out
	}
	pkgs := []struct {
		p   Package
		ids []string
	}{
		{Package{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.90-1"}, ids("DEBIAN-CVE", 0, 10639)},
		{Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux", Version: "5.15.0-100.110"}, append(ids("UBUNTU-CVE", 0, 10132), ids("UBUNTU-CVE", 20000, 20027)...)},
		{Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux-aws", Version: "5.15.0-1050.55"}, append(ids("UBUNTU-CVE", 0, 10132), ids("UBUNTU-CVE", 21000, 21344)...)},
		{Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux-gcp", Version: "5.15.0-1040.48"}, append(ids("UBUNTU-CVE", 0, 10132), ids("UBUNTU-CVE", 22000, 22200)...)},
		{Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-aws", Version: "6.8.0-1009.9"}, ids("UBUNTU-CVE", 1500, 14240)},
		{Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-gcp", Version: "6.8.0-1007.7"}, append(ids("UBUNTU-CVE", 1500, 14240), ids("UBUNTU-CVE", 23000, 23221)...)},
		{Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}, []string{"GHSA-35jh-r3h4-6jhm"}},
		{Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl", Version: "3.0.2-0ubuntu1.10"}, append(ids("USN", 0, 5), "UBUNTU-CVE-00007")},
	}
	byPkg := map[string][]string{}
	var out []Package
	for _, e := range pkgs {
		byPkg[e.p.Ecosystem+"/"+e.p.Name+"@"+e.p.Version] = e.ids
		out = append(out, e.p)
	}
	return byPkg, out
}

// fleetServer serves kernelFleet's lists paged at 1000 ids, as OSV does, and
// record(id) for any advisory id (a one-line record when nil).
func fleetServer(t *testing.T, byPkg map[string][]string, record func(id string) string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []batchQuery `json:"queries"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		results := make([]batchResult, len(body.Queries))
		for i, q := range body.Queries {
			all := byPkg[q.Package.Ecosystem+"/"+q.Package.Name+"@"+q.Version]
			from := 0
			if q.PageToken != "" {
				from, _ = strconv.Atoi(q.PageToken)
			}
			to := min(from+1000, len(all))
			for _, id := range all[from:to] {
				results[i].Vulns = append(results[i].Vulns, struct {
					ID string `json:"id"`
				}{ID: id})
			}
			if to < len(all) {
				results[i].NextPageToken = strconv.Itoa(to)
			}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"results": results}))
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		if record != nil {
			fmt.Fprint(w, record(r.PathValue("id")))
			return
		}
		fmt.Fprintf(w, `{"id":%q}`, r.PathValue("id"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// On the reviewer's real kernel shapes every distinct advisory is fetched
// exactly once — no part boundary or cache decides it — every package is
// answered in full, and the small packages are answered before any
// kernel-sized one.
func TestQueryEach_KernelFleetFetchesEachAdvisoryOnce(t *testing.T) {
	byPkg, pkgs := kernelFleet()
	srv := fleetServer(t, byPkg, nil)
	fetches := countFetches(srv)

	// Keep the pool's connections alive: 25k fetches on fresh ones exhaust
	// the test host's ephemeral ports.
	srv.Client().Transport.(*http.Transport).MaxIdleConnsPerHost = hydrateConcurrency
	got, err := collect(t, newTestClient(srv), context.Background(), pkgs, time.Time{})
	require.NoError(t, err)

	unique := map[string]bool{}
	for _, ids := range byPkg {
		for _, id := range ids {
			unique[id] = true
		}
	}
	require.Greater(t, len(unique), 24000, "the fleet's distinct advisories")
	require.Len(t, fetches.byID, len(unique))
	for id, n := range fetches.byID {
		require.Equal(t, 1, n, "%s fetched once", id)
	}

	require.Len(t, got, len(pkgs), "every package answered once")
	for i, a := range got {
		require.False(t, a.Incomplete, a.Package)
		require.Len(t, a.Vulns, len(byPkg[a.Package.Ecosystem+"/"+a.Package.Name+"@"+a.Package.Version]), a.Package)
		if i < 2 {
			require.Less(t, len(a.Vulns), 10, "small packages complete first, not behind the kernels: %v", a.Package)
		}
	}
}

// Past the read deadline no advisory is dispatched: a package that names one
// is answered incomplete (asked again, never read as clean), a package naming
// none is complete, and the pass does not fail.
func TestQueryEach_ReadDeadlineAnswersTheRestIncomplete(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-a"}},
		records:    map[string]string{"GHSA-a": `{"id":"GHSA-a"}`},
	}
	srv := f.server(t)
	fetches := countFetches(srv)
	a, clean := Package{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, Package{Ecosystem: "npm", Name: "b", Version: "1.0.0"}

	got, err := collect(t, newTestClient(srv), context.Background(), []Package{a, clean}, time.Now().Add(-time.Second))
	require.NoError(t, err)
	require.Zero(t, fetches.all.Load())
	require.ElementsMatch(t, []Answer{{Package: clean}, {Package: a, Incomplete: true}}, got)
}

// While fn is busy the pool does not run ahead: at most the in-flight fetches
// and a channel's worth of read records are decoded, never the pass.
func TestQueryEach_HoldsOnlyInFlightDecodes(t *testing.T) {
	f := &fakeOSV{vulnsByPkg: map[string][]string{"npm/small@1.0.0": {"GHSA-small"}}, records: map[string]string{"GHSA-small": `{"id":"GHSA-small"}`}}
	var big []string
	for i := range 200 {
		id := fmt.Sprintf("GHSA-%03d", i)
		big = append(big, id)
		f.records[id] = fmt.Sprintf(`{"id":%q}`, id)
	}
	f.vulnsByPkg["npm/big@1.0.0"] = big
	srv := f.server(t)
	fetches := countFetches(srv)

	first := true
	err := newTestClient(srv).QueryEach(context.Background(), []Package{
		{Ecosystem: "npm", Name: "small", Version: "1.0.0"}, {Ecosystem: "npm", Name: "big", Version: "1.0.0"},
	}, time.Time{}, func(a Answer) error {
		if first {
			first = false
			require.Equal(t, "small", a.Package.Name)
			// Results arrive out of order, so records of the big package may
			// already have been read (and held as its pending answer) before
			// this one; what must hold is that reading stalls while fn is busy:
			// only the pool's in-flight fetches and its output channel fill.
			before := fetches.all.Load()
			time.Sleep(200 * time.Millisecond)
			require.LessOrEqual(t, fetches.all.Load()-before, int64(2*hydrateConcurrency+1),
				"records decoded while fn is busy: the pool and its channel, not the pass")
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, int64(201), fetches.all.Load())
}

// A run whose context ends mid-read (a worker capacity deferral, shutdown)
// stops fetching and fails with the cause: the packages it had not finished
// are never answered, and the advisories it had not reached are not each
// fetched and logged.
func TestQueryEach_EndedContextStopsAndReturnsCause(t *testing.T) {
	deferred := errors.New("work deferred")
	ctx, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(nil) })
	var served atomic.Int64
	ids := make([]string, 200)
	for i := range ids {
		ids[i] = fmt.Sprintf("GHSA-%03d", i)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, _ *http.Request) {
		var res batchResult
		for _, id := range ids {
			res.Vulns = append(res.Vulns, struct {
				ID string `json:"id"`
			}{ID: id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []batchResult{res}})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		if served.Add(1) == 1 {
			cancel(deferred)
		}
		fmt.Fprintf(w, `{"id":%q}`, r.PathValue("id"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	got, err := collect(t, newTestClient(srv), ctx, []Package{{Ecosystem: "npm", Name: "big", Version: "1.0.0"}}, time.Time{})
	require.ErrorIs(t, err, deferred)
	require.Empty(t, got, "a partial answer is never handed on")
	require.Less(t, served.Load(), int64(hydrateConcurrency*2), "fetching stops once the run ended")
}

// A package whose every advisory failed degrades like a single failure: it is
// incomplete, and the pass still answers the rest. Only a pass with no
// successful fetch at all fails (TestQuery_AllHydrateFailuresError).
func TestQueryEach_FailedAdvisoryIsIncompleteNotFatal(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-missing"}, "npm/b@1.0.0": {"GHSA-ok"}},
		records:    map[string]string{"GHSA-ok": `{"id":"GHSA-ok"}`},
	}
	a, b := Package{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, Package{Ecosystem: "npm", Name: "b", Version: "1.0.0"}
	got, incomplete, err := newTestClient(f.server(t)).Query(context.Background(), []Package{a, b})
	require.NoError(t, err)
	require.True(t, incomplete[a], "a's advisory was not read")
	require.False(t, incomplete[b])
	require.Len(t, got[b], 1)
}

// fn's error stops the pass and is returned.
func TestQueryEach_CallbackErrorStops(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-a"}, "npm/b@1.0.0": {"GHSA-b"}},
		records:    map[string]string{"GHSA-a": `{"id":"GHSA-a"}`, "GHSA-b": `{"id":"GHSA-b"}`},
	}
	boom := errors.New("record failed")
	calls := 0
	err := newTestClient(f.server(t)).QueryEach(context.Background(), []Package{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, {Ecosystem: "npm", Name: "b", Version: "1.0.0"},
	}, time.Time{}, func(Answer) error {
		calls++
		return boom
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, 1, calls)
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
	byPkg, pkgs := kernelFleet()
	p := pkgs[4] // Ubuntu 24.04 linux-aws: 12,740 advisories
	ids, partial, err := newTestClient(fleetServer(t, byPkg, nil)).queryIDs(context.Background(), []Package{p})
	require.NoError(t, err)
	require.Empty(t, partial, "a kernel-sized advisory list is read in full")
	require.Len(t, ids[p], 12740)
}

// hitView is everything a finding takes from a Hit.
type hitView struct {
	CheckID, Title, Description, Fixed string
	Severity, RecordSeverity           string
	Meta                               map[string]string
}

func viewHits(p Package, hits []Hit) []hitView {
	var out []hitView
	for _, h := range hits {
		title, desc := h.Describe(p.Name)
		out = append(out, hitView{CheckID: h.CheckID, Title: title, Description: desc, Fixed: h.FixedVersion(p),
			Severity: string(h.Severity), RecordSeverity: string(h.RecordSeverity), Meta: h.Metadata()})
	}
	return out
}

// The streamed, per-package-trimmed answer gives every finding exactly what
// the whole-record path gave: on recorded fixtures across Red Hat and SUSE
// (re-checked families), Debian, Ubuntu and PyPI, a withdrawn record, a
// re-checked record listing no package (incomplete), and an Ubuntu kernel
// record whose other-source entry decides ShippedUnder for an unsourced
// binary.
func TestQueryEach_MatchesTheWholeRecordPath(t *testing.T) {
	records := map[string]string{}
	paths, err := filepath.Glob("testdata/*.json")
	require.NoError(t, err)
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var rec struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(raw, &rec))
		records[rec.ID] = string(raw)
	}
	const noble = "Ubuntu:24.04:LTS"
	records["UBUNTU-CVE-2026-0001"] = `{"id":"UBUNTU-CVE-2026-0001","upstream":["CVE-2026-0001"],"severity":[{"type":"Ubuntu","score":"medium"}],"affected":[
		{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux-aws"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-1009.9"}]}],"versions":["6.8.0-1001.1","6.8.0-1002.2"]},
		{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux-aws-hwe"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-1009.9"}]}],"versions":["6.8.0-1005.5"]},
		{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux-aws"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.15.0-1099.1"}]}],"versions":["5.15.0-1001.1"]}]}`
	records["GHSA-gone-0000-0000"] = `{"id":"GHSA-gone-0000-0000","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"brotli"}}]}`
	records["RHSA-2026:0000"] = `{"id":"RHSA-2026:0000","aliases":["CVE-2026-0002"]}`

	asks := map[Package][]string{
		{Ecosystem: "Red Hat:9", Name: "openssl-libs", Version: "1:3.0.7-24.el9"}:      {"RHSA-2024:2447", "RHBA-2025:6314"},
		{Ecosystem: "Red Hat:9", Name: "openssl-libs", Version: "1:3.0.7-27.el9"}:      {"RHSA-2024:2447", "RHBA-2025:6314"},
		{Ecosystem: "Red Hat:10", Name: "openssl", Version: "1:3.2.2-1.el10"}:          {"RHBA-2025:6314"},
		{Ecosystem: "Red Hat:9", Name: "openssl", Version: "1:3.0.7-24.el9"}:           {"RHSA-2024:2447", "RHSA-2026:0000"},
		{Ecosystem: "SUSE:15.5", Name: "openssl-3", Version: "3.0.8-150500.5.1"}:       {"SUSE-SU-2023:2620-1"},
		{Ecosystem: "SUSE:15.4", Name: "openssl-3", Version: "3.0.8-150400.4.1"}:       {"SUSE-SU-2023:2620-1"},
		{Ecosystem: "openSUSE:Leap 15.5", Name: "openssl-3", Version: "3.0.8-1"}:       {"SUSE-SU-2023:2620-1"},
		{Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9"}:                     {"DSA-5611-1", "DEBIAN-CVE-2023-6246"},
		{Ecosystem: "Debian:12", Name: "gcc-11", Version: "11.3.0-12"}:                 {"DEBIAN-CVE-2023-4039"},
		{Ecosystem: "Debian:12", Name: "gcc-12", Version: "12.2.0-14"}:                 {"DEBIAN-CVE-2023-4039"},
		{Ecosystem: "Debian:13", Name: "glibc", Version: "2.41-12"}:                    {"DEBIAN-CVE-2019-1010022"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl", Version: "3.0.2-0ubuntu1.10"}: {"USN-0000-1"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "krb5", Version: "1.19.2-2ubuntu0.13"}:   {"UBUNTU-CVE-0000-0001"},
		{Ecosystem: "PyPI", Name: "Brotli", Version: "1.2.0"}:                          {"GHSA-9v8h-qqgm-4m35", "PYSEC-2026-4322", "GHSA-gone-0000-0000"},
		{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1002.2"}:                 {"UBUNTU-CVE-2026-0001"},
		{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1005.5"}:                 {"UBUNTU-CVE-2026-0001"},
		{Ecosystem: noble, Name: "linux-aws", Version: "7.0.0-1021.22~24.04.1"}:        {"UBUNTU-CVE-2026-0001"},
	}
	f := &fakeOSV{vulnsByPkg: map[string][]string{}, records: records}
	var pkgs []Package
	for p, ids := range asks {
		f.vulnsByPkg[targetFor(p.Ecosystem).queryEcosystem+"/"+p.Name+"@"+p.Version] = ids
		pkgs = append(pkgs, p)
	}
	got, err := collect(t, newTestClient(f.server(t)), context.Background(), pkgs, time.Time{})
	require.NoError(t, err)
	require.Len(t, got, len(pkgs))

	sawIncomplete, sawShippedDrop := false, false
	for _, a := range got {
		p := a.Package
		// The whole-record path: every record decoded in full, matched as the
		// single-pass Query did before the stream.
		var whole []Vuln
		wantIncomplete := false
		for _, id := range asks[p] {
			v, err := ParseVuln(strings.NewReader(records[id]))
			require.NoError(t, err)
			switch {
			case v.withdrawn:
			case targetFor(p.Ecosystem).recheck && len(v.affected) == 0:
				wantIncomplete = true
			case v.affectsPackage(p):
				whole = append(whole, v)
			}
		}
		require.Equal(t, wantIncomplete, a.Incomplete, p)
		for _, v := range a.Vulns {
			require.NotNil(t, v.reducedTo, "%v holds %s reduced to its own answer", p, v.ID)
			require.Equal(t, p, *v.reducedTo)
			require.Nil(t, v.affected, "%v holds no affected[] of %s", p, v.ID)
			require.Nil(t, v.scores)
		}
		sawIncomplete = sawIncomplete || wantIncomplete
		require.Equal(t, viewHits(p, Hits(p, whole)), viewHits(p, Hits(p, a.Vulns)), p)
		require.Equal(t, viewHits(p, Hits(p, ShippedUnder(p, whole))), viewHits(p, Hits(p, ShippedUnder(p, a.Vulns))), "ShippedUnder %v", p)
		sawShippedDrop = sawShippedDrop || len(ShippedUnder(p, whole)) < len(whole)
	}
	require.True(t, sawIncomplete, "the corpus covers a re-checked record listing no package")
	require.True(t, sawShippedDrop, "the corpus covers ShippedUnder dropping an advisory on another source's entry")
}

// thirtyKernels is a large multi-cloud fleet: 30 kernel sources (flavour ×
// release), each naming 12,500 of 25,000 shared advisories, so 375k
// (package, advisory) pairs wait together. Records carry a ~700-byte details
// text, an upstream CVE and an own entry with a fix, as Ubuntu's do.
func thirtyKernels() (map[string][]string, []Package, func(id string) string) {
	const total, each = 25000, 12500
	byPkg := map[string][]string{}
	var pkgs []Package
	for k := range 30 {
		p := Package{Ecosystem: fmt.Sprintf("Ubuntu:%d.04:LTS", 20+2*(k%3)), Name: fmt.Sprintf("linux-flavour%02d", k/3), Version: "6.8.0-1009.9"}
		pkgs = append(pkgs, p)
		ids := make([]string, each)
		for i := range ids {
			ids[i] = fmt.Sprintf("UBUNTU-CVE-2026-%05d", (k*833+i)%total)
		}
		byPkg[p.Ecosystem+"/"+p.Name+"@"+p.Version] = ids
	}
	details := strings.Repeat("A use-after-free in the kernel's networking stack could let a local attacker escalate privileges. ", 7)
	record := func(id string) string {
		return fmt.Sprintf(`{"id":%q,"upstream":[%q],"summary":"kernel: use-after-free","details":%q,"severity":[{"type":"Ubuntu","score":"medium"}]}`,
			id, "CVE-"+strings.TrimPrefix(id, "UBUNTU-CVE-"), details)
	}
	return byPkg, pkgs, record
}

// The waiting answers of 30 kernel sources sharing 25k advisories stay under
// 128 MiB of accounted state: nothing is shed under that cap. Under a lower
// cap the packages ranked last in the caller's order yield first, answered
// incomplete (asked again, never clean), and every package is still answered.
func TestQueryEach_PendingStateIsBoundedAndShedsLastRankedFirst(t *testing.T) {
	byPkg, pkgs, record := thirtyKernels()
	for _, tc := range []struct {
		name string
		cap  int64
		shed bool
	}{
		{"30 kernels fit the stated bound", 128 << 20, false},
		{"a lower cap sheds the last-ranked", 48 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fleetServer(t, byPkg, record)
			srv.Client().Transport.(*http.Transport).MaxIdleConnsPerHost = hydrateConcurrency
			c := newTestClient(srv)
			c.maxPending = tc.cap
			got, err := collect(t, c, context.Background(), pkgs, time.Time{})
			require.NoError(t, err)
			require.Len(t, got, len(pkgs))

			rank := map[Package]int{}
			for i, p := range pkgs {
				rank[p] = i
			}
			lastComplete, firstShed := -1, len(pkgs)
			for _, a := range got {
				if a.Incomplete {
					require.Empty(t, a.Vulns, "a shed package holds nothing")
					firstShed = min(firstShed, rank[a.Package])
				} else {
					require.Len(t, a.Vulns, 12500)
					lastComplete = max(lastComplete, rank[a.Package])
				}
			}
			if !tc.shed {
				require.Equal(t, len(pkgs), firstShed, "nothing is shed under the bound")
				return
			}
			require.Less(t, firstShed, len(pkgs), "the cap was reached")
			require.Less(t, lastComplete, firstShed, "the packages ranked last yield first")
		})
	}
}
