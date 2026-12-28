package estate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

// KernelAdvisories is how many advisories the kernel host's linux package
// carries. It sits above the 10,000 at which the OSV walk used to stop; the
// records are synthetic (DEBIAN-CVE-2099-*), shaped like Debian's.
var KernelAdvisories = 10_050

// osvPage is osv.dev's page size for one query's results.
const osvPage = 1000

type advisoryKey struct{ ecosystem, name, version string }

// advisory is one synthetic record.
type advisory struct {
	id, cve, ecosystem, name, fixed, cvss string
}

func (a advisory) json() []byte {
	body := map[string]any{
		"id":       a.id,
		"modified": "2026-01-01T00:00:00Z",
		"upstream": []string{a.cve},
		"summary":  "SYNTHETIC fixture advisory for the invariant suite",
		"details":  "Synthetic record shaped like a Debian security tracker entry. Not a real vulnerability.",
		"severity": []map[string]string{{"type": "CVSS_V3", "score": a.cvss}},
		"affected": []map[string]any{{
			"package": map[string]string{"ecosystem": a.ecosystem, "name": a.name},
			"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": a.fixed}}}},
		}},
	}
	out, _ := json.Marshal(body)
	return out
}

const (
	cvssHigh   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	cvssMedium = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
)

// Advisories is the fixture's advisory set, keyed by the package version a
// query names. Debian packages are queried by source name.
func Advisories() map[advisoryKey][]advisory {
	out := map[advisoryKey][]advisory{}
	add := func(k advisoryKey, a advisory) { out[k] = append(out[k], a) }
	for i := range KernelAdvisories {
		add(advisoryKey{"Debian:12", "linux", KernelVulnerable}, advisory{
			id: fmt.Sprintf("DEBIAN-CVE-2099-%06d", 100000+i), cve: fmt.Sprintf("CVE-2099-%06d", 100000+i),
			ecosystem: "Debian:12", name: "linux", fixed: KernelFixed, cvss: cvssMedium})
	}
	add(advisoryKey{"Debian:12", "zlib", SharedZlib}, advisory{id: "DEBIAN-CVE-2099-000001", cve: "CVE-2099-000001",
		ecosystem: "Debian:12", name: "zlib", fixed: "1:1.2.13.dfsg-2", cvss: cvssHigh})
	add(advisoryKey{"Debian:11", "openssl", "1.1.1w-0+deb11u1"}, advisory{id: "DEBIAN-CVE-2099-000002", cve: "CVE-2099-000002",
		ecosystem: "Debian:11", name: "openssl", fixed: "1.1.1w-0+deb11u2", cvss: cvssHigh})
	return out
}

// OSV serves /v1/querybatch and /v1/vulns/{id} from Advisories, paging a
// query's results the way osv.dev does.
type OSV struct {
	byKey map[advisoryKey][]advisory
	byID  map[string]advisory
	// Queries and Details count the calls, so a test can see the walk ran.
	Queries, Details atomic.Int64
}

// NewOSV builds the fixture.
func NewOSV() *OSV {
	o := &OSV{byKey: Advisories(), byID: map[string]advisory{}}
	for _, list := range o.byKey {
		for _, a := range list {
			o.byID[a.id] = a
		}
	}
	return o
}

// ServeHTTP answers the two OSV endpoints the client calls.
func (o *OSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
		o.Queries.Add(1)
		o.queryBatch(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		o.Details.Add(1)
		a, ok := o.byID[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(a.json())
	default:
		http.NotFound(w, r)
	}
}

func (o *OSV) queryBatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Queries []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Version   string `json:"version"`
			PageToken string `json:"page_token"`
		} `json:"queries"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	type vuln struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	}
	type result struct {
		Vulns         []vuln `json:"vulns"`
		NextPageToken string `json:"next_page_token,omitempty"`
	}
	results := make([]result, len(body.Queries))
	for i, q := range body.Queries {
		list := o.byKey[advisoryKey{q.Package.Ecosystem, q.Package.Name, q.Version}]
		start, _ := strconv.Atoi(q.PageToken)
		end := min(start+osvPage, len(list))
		res := result{Vulns: []vuln{}}
		for _, a := range list[min(start, end):end] {
			res.Vulns = append(res.Vulns, vuln{ID: a.id, Modified: "2026-01-01T00:00:00Z"})
		}
		if end < len(list) {
			res.NextPageToken = strconv.Itoa(end)
		}
		results[i] = res
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}
