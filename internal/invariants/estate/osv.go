package estate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/vulngraph/vulngraph/internal/invariants/corpus"
)

// KernelAdvisories is how many advisories the kernel host's linux package
// carries. It sits above the 10,000 at which the OSV walk used to stop; the
// records are synthetic (DEBIAN-CVE-2099-*), shaped like Debian's. Every
// other package the estate runs is answered from the recorded corpus
// (internal/invariants/corpus): real Debian 12, Debian 11 and RHEL 9
// advisories.
var KernelAdvisories = 10_050

// osvPage is osv.dev's page size for one query's results.
const osvPage = corpus.PageSize

// corpusToken marks a page token the corpus issued, so the next page of
// that query goes back to it.
const corpusToken = "corpus:"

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

const cvssMedium = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"

// Advisories is the synthetic advisory set: the kernel host's.
func Advisories() map[advisoryKey][]advisory {
	out := map[advisoryKey][]advisory{}
	for i := range KernelAdvisories {
		k := advisoryKey{"Debian:12", "linux", KernelVulnerable}
		out[k] = append(out[k], advisory{
			id: fmt.Sprintf("DEBIAN-CVE-2099-%06d", 100000+i), cve: fmt.Sprintf("CVE-2099-%06d", 100000+i),
			ecosystem: "Debian:12", name: "linux", fixed: KernelFixed, cvss: cvssMedium})
	}
	return out
}

// OSV serves /v1/querybatch and /v1/vulns/{id}: the synthetic kernel
// advisories from memory, every recorded package version from the corpus,
// and a package version neither holds as having no advisory. The estate's
// own invented versions (the Debian 11 image's zlib) are of that last kind.
type OSV struct {
	byKey    map[advisoryKey][]advisory
	byID     map[string]advisory
	recorded *corpus.Corpus
	replay   http.Handler
	// Queries and Details count the calls, so a test can see the walk ran;
	// Unrecorded counts the package versions answered as having none.
	Queries, Details, Unrecorded atomic.Int64
}

// NewOSV builds the fixture over the recorded corpus.
func NewOSV() (*OSV, error) {
	c, err := corpus.Load()
	if err != nil {
		return nil, fmt.Errorf("NewOSV: %w", err)
	}
	o := &OSV{byKey: Advisories(), byID: map[string]advisory{}, recorded: c, replay: c.Handler()}
	for _, list := range o.byKey {
		for _, a := range list {
			o.byID[a.id] = a
		}
	}
	return o, nil
}

// ServeHTTP answers the two OSV endpoints the client calls.
func (o *OSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
		o.Queries.Add(1)
		o.queryBatch(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		o.Details.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		if a, ok := o.byID[id]; ok {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(a.json())
			return
		}
		o.replay.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

type wireQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type wireResult struct {
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified,omitempty"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token,omitempty"`
}

func (o *OSV) queryBatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Queries []wireQuery `json:"queries"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	results := make([]wireResult, len(body.Queries))
	var toCorpus []wireQuery
	var at []int
	for i, q := range body.Queries {
		k := advisoryKey{q.Package.Ecosystem, q.Package.Name, q.Version}
		_, recorded := o.recorded.Query(corpus.Key{Ecosystem: k.ecosystem, Name: k.name, Version: k.version})
		switch {
		case len(o.byKey[k]) > 0:
			results[i] = o.synthetic(o.byKey[k], q.PageToken)
		case recorded || strings.HasPrefix(q.PageToken, corpusToken):
			toCorpus = append(toCorpus, q)
			at = append(at, i)
		default:
			o.Unrecorded.Add(1)
		}
	}
	if len(toCorpus) > 0 {
		replayed, err := o.replayBatch(toCorpus)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for j, i := range at {
			results[i] = replayed[j]
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

func (o *OSV) synthetic(list []advisory, token string) wireResult {
	start, _ := strconv.Atoi(token)
	end := min(start+osvPage, len(list))
	var res wireResult
	for _, a := range list[min(start, end):end] {
		res.Vulns = append(res.Vulns, struct {
			ID       string `json:"id"`
			Modified string `json:"modified,omitempty"`
		}{ID: a.id, Modified: "2026-01-01T00:00:00Z"})
	}
	if end < len(list) {
		res.NextPageToken = strconv.Itoa(end)
	}
	return res
}

// replayBatch asks the corpus for the recorded queries of a batch, in order.
func (o *OSV) replayBatch(queries []wireQuery) ([]wireResult, error) {
	payload, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, fmt.Errorf("replayBatch: %w", err)
	}
	rec := httptest.NewRecorder()
	o.replay.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/querybatch", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		return nil, fmt.Errorf("replayBatch: corpus answered %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Results []wireResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		return nil, fmt.Errorf("replayBatch: %w", err)
	}
	if len(out.Results) != len(queries) {
		return nil, fmt.Errorf("replayBatch: %d results for %d queries", len(out.Results), len(queries))
	}
	return out.Results, nil
}
