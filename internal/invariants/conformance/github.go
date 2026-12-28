package conformance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// GitHub is a GitHub App protocol fixture for one installation: the token
// exchange, the installation's repository listing (paged as GitHub pages
// it) and each repository's SBOM through the asynchronous report protocol.
// Every other read answers 404, as GitHub does for a feature the App cannot
// see. Serve it over TLS (httptest.NewTLSServer): the SBOM download must be
// https.
type GitHub struct {
	mu    sync.Mutex
	repos []GitHubRepo
	// unlisted are repositories the listing leaves out from its n-th call
	// on (1 is the first), though they still exist: a listing that drifted
	// between a plan and a batch.
	unlisted map[string]int
	listings int
}

// GitHubRepo is one repository of the installation and the npm packages
// its SBOM lists.
type GitHubRepo struct {
	Name     string // owner/name
	Packages int
}

// GitHubProtocol names GitHub requests and renders GitHub errors.
type GitHubProtocol struct{}

// The GitHub operations a fault can name.
const (
	OpGitHubRepos = "GET /installation/repositories"
	OpGitHubToken = "POST /app/installations/{id}/access_tokens"
	OpGitHubSBOM  = "GET /repos/{repo}/dependency-graph/sbom/generate-report"
	githubPerPage = 100
	sbomReportID  = "00000000-0000-4000-8000-000000000001"
)

// SetRepos replaces the installation's repositories.
func (g *GitHub) SetRepos(repos ...GitHubRepo) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.repos = slices.Clone(repos)
}

// Unlist leaves name out of every listing from the next one after the
// following `after` listings: Unlist(name, 0) drops it from the next.
func (g *GitHub) Unlist(name string, after int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.unlisted == nil {
		g.unlisted = map[string]int{}
	}
	g.unlisted[name] = g.listings + after + 1
}

// Relist ends every Unlist.
func (g *GitHub) Relist() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.unlisted = nil
}

// Parse names a request by its route, the repository it is for and its
// page.
func (GitHubProtocol) Parse(r *http.Request) Request {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)
	path := r.URL.Path
	if rest, ok := strings.CutPrefix(path, "/repos/"); ok {
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) >= 2 {
			tail := ""
			if len(parts) == 3 {
				tail = "/" + parts[2]
			}
			return Request{Op: r.Method + " /repos/{repo}" + tail, Scope: parts[0] + "/" + parts[1], Page: page}
		}
	}
	if rest, ok := strings.CutPrefix(path, "/app/installations/"); ok {
		id, tail, _ := strings.Cut(rest, "/")
		return Request{Op: r.Method + " /app/installations/{id}/" + tail, Scope: id, Page: page}
	}
	return Request{Op: r.Method + " " + path, Page: page}
}

// WriteError answers as GitHub does: a refusal names the permission the
// App lacks; a throttle is a secondary rate limit with budget left.
func (GitHubProtocol) WriteError(w http.ResponseWriter, _ *http.Request, c Class, _ string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-RateLimit-Limit", "5000")
	w.Header().Set("X-RateLimit-Remaining", "4000")
	switch c {
	case Forbidden:
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"message":"Resource not accessible by integration","documentation_url":"https://docs.github.com/rest"}`)
	case Throttle:
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(w, `{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again."}`)
	default:
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprint(w, `{"message":"Server Error"}`)
	}
}

// ServeHTTP answers one GitHub call.
func (g *GitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req := GitHubProtocol{}.Parse(r)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-RateLimit-Limit", "5000")
	w.Header().Set("X-RateLimit-Remaining", "4999")
	switch {
	case req.Op == OpGitHubToken:
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, `{"message":"A JSON web token could not be decoded"}`, http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":"ghs_fixture_%s","permissions":{"metadata":"read","contents":"read","administration":"read"}}`, req.Scope)
	case req.Op == OpGitHubRepos:
		g.listRepos(w, req)
	case strings.HasPrefix(req.Op, "GET /repos/{repo}/dependency-graph/sbom/"):
		g.sbom(w, r, req)
	default:
		http.NotFound(w, r)
	}
}

// Listed is the repositories the next listing returns.
func (g *GitHub) listed(call int) []GitHubRepo {
	var out []GitHubRepo
	for _, repo := range g.repos {
		if from, ok := g.unlisted[repo.Name]; ok && call >= from {
			continue
		}
		out = append(out, repo)
	}
	return out
}

func (g *GitHub) listRepos(w http.ResponseWriter, req Request) {
	g.mu.Lock()
	if req.Page == 1 {
		g.listings++
	}
	repos := g.listed(g.listings)
	g.mu.Unlock()
	from := (req.Page - 1) * githubPerPage
	type owner struct {
		ID int `json:"id"`
	}
	type repo struct {
		ID            int    `json:"id"`
		Owner         owner  `json:"owner"`
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		HTMLURL       string `json:"html_url"`
		Visibility    string `json:"visibility"`
		Archived      bool   `json:"archived"`
		Language      string `json:"language"`
		DefaultBranch string `json:"default_branch"`
	}
	page := struct {
		TotalCount   int    `json:"total_count"`
		Repositories []repo `json:"repositories"`
	}{TotalCount: len(repos), Repositories: []repo{}}
	for i := from; i < min(from+githubPerPage, len(repos)); i++ {
		_, name, _ := strings.Cut(repos[i].Name, "/")
		page.Repositories = append(page.Repositories, repo{ID: 7000 + i, Owner: owner{ID: 1001}, Name: name, FullName: repos[i].Name,
			HTMLURL: "https://github.example.com/" + repos[i].Name, Visibility: "private", Language: "Go", DefaultBranch: "main"})
	}
	_ = json.NewEncoder(w).Encode(page)
}

func (g *GitHub) sbom(w http.ResponseWriter, r *http.Request, req Request) {
	prefix := "https://" + r.Host + "/repos/" + req.Scope + "/dependency-graph/sbom/"
	switch {
	case strings.HasSuffix(r.URL.Path, "/generate-report"):
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"sbom_url":%q}`, prefix+"fetch-report/"+sbomReportID)
	case strings.Contains(r.URL.Path, "/fetch-report/"):
		w.Header().Set("Location", prefix+"fixture-report")
		w.WriteHeader(http.StatusFound)
	case strings.HasSuffix(r.URL.Path, "/fixture-report"):
		g.mu.Lock()
		n := 0
		for _, repo := range g.repos {
			if repo.Name == req.Scope {
				n = repo.Packages
			}
		}
		g.mu.Unlock()
		type ref struct {
			ReferenceType    string `json:"referenceType"`
			ReferenceLocator string `json:"referenceLocator"`
		}
		type pkg struct {
			SPDXID       string `json:"SPDXID"`
			Name         string `json:"name"`
			VersionInfo  string `json:"versionInfo"`
			ExternalRefs []ref  `json:"externalRefs"`
		}
		doc := struct {
			SPDXID      string `json:"SPDXID"`
			SPDXVersion string `json:"spdxVersion"`
			Packages    []pkg  `json:"packages"`
		}{SPDXID: "SPDXRef-DOCUMENT", SPDXVersion: "SPDX-2.3", Packages: []pkg{}}
		for i := range n {
			name := fmt.Sprintf("acme-lib-%03d", i)
			doc.Packages = append(doc.Packages, pkg{SPDXID: "SPDXRef-" + name, Name: name, VersionInfo: "1.0.0",
				ExternalRefs: []ref{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/" + name + "@1.0.0"}}})
		}
		_ = json.NewEncoder(w).Encode(doc)
	default:
		http.NotFound(w, r)
	}
}
