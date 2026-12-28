package corpus

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// PageSize is how many ids one querybatch result carries before a page
// token, matching OSV's own page length so the client's pagination walk runs
// on replay as it does live.
const PageSize = 1000

// tokenPrefix marks a page token the fixture issued; unrecordedToken is the
// one handed out past a first-page-only recording, which fails if followed.
const (
	tokenPrefix     = "corpus:"
	unrecordedToken = tokenPrefix + "unrecorded"
	maxRequestBytes = 8 << 20
	maxBatchQueries = 1000
)

// Handler serves the recording on OSV's routes: POST /v1/querybatch and
// GET /v1/vulns/{id}. Wrap it in an httptest.Server and point the client at
// it (osv.NewFixtureClient in integration builds).
func (c *Corpus) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", c.serveBatch)
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		doc, ok := c.vulns[r.PathValue("id")]
		if !ok {
			writeError(w, http.StatusNotFound, "corpus: advisory "+r.PathValue("id")+" is not recorded")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	})
	return mux
}

type wireQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token"`
}

type wireVuln struct {
	ID string `json:"id"`
}

type wireResult struct {
	Vulns         []wireVuln `json:"vulns,omitempty"`
	NextPageToken string     `json:"next_page_token,omitempty"`
}

func (c *Corpus) serveBatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Queries []wireQuery `json:"queries"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "corpus: decode: "+err.Error())
		return
	}
	if len(body.Queries) > maxBatchQueries {
		writeError(w, http.StatusBadRequest, "corpus: more than 1000 queries in one batch")
		return
	}
	results := make([]wireResult, len(body.Queries))
	for i, wq := range body.Queries {
		k := Key{wq.Package.Ecosystem, wq.Package.Name, wq.Version}
		q, ok := c.queries[k]
		if !ok {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("corpus: query %d (%s %s %q) is not recorded", i, k.Ecosystem, k.Name, k.Version))
			return
		}
		res, err := page(q, wq.PageToken)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("corpus: query %d: %v", i, err))
			return
		}
		results[i] = res
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

// page is one page of a recorded answer. A first-page-only recording ends
// with a token that cannot be followed: the rest was never recorded.
func page(q Query, token string) (wireResult, error) {
	start := 0
	if token != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(token, tokenPrefix))
		if err != nil || !strings.HasPrefix(token, tokenPrefix) || n <= 0 || n > len(q.IDs) {
			return wireResult{}, fmt.Errorf("page token %q is not one this recording issued", token)
		}
		start = n
	}
	end := min(start+PageSize, len(q.IDs))
	var res wireResult
	for _, id := range q.IDs[start:end] {
		res.Vulns = append(res.Vulns, wireVuln{ID: id})
	}
	switch {
	case end < len(q.IDs):
		res.NextPageToken = tokenPrefix + strconv.Itoa(end)
	case q.FirstPageOnly:
		res.NextPageToken = unrecordedToken
	}
	return res, nil
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": status, "message": msg})
}
