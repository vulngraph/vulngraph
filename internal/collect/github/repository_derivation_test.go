package github

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/repocache"
	"github.com/vulngraph/vulngraph/internal/collect"
)

const derivationInsecureTF = `
resource "aws_ebs_volume" "vol" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false
}
`

const derivationManifest = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: billing\n" +
	"spec:\n  template:\n    spec:\n      containers:\n        - image: ghcr.io/org/api:1.0\n"

// derivationRepo is one repository served by derivationEstate.
type derivationRepo struct {
	treeSHA       string
	defaultBranch string
	pushedAt      string
	truncated     bool
	// treeStatus, when set, is the status the tree listing fails with.
	treeStatus  int
	files       map[string]string
	deniedFiles map[string]bool
	// oversized files are answered the way GitHub answers a file too large
	// to inline.
	oversized  map[string]bool
	purls      []string
	sbomDenied bool
	archived   bool
	// rateLimited answers every tree and file request the way GitHub answers
	// an installation whose request budget is spent.
	rateLimited bool
	// secondaryLimited answers every tree request with a secondary rate
	// limit that asks for an immediate retry.
	secondaryLimited bool
}

func newDerivationRepo(treeSHA string) *derivationRepo {
	return &derivationRepo{
		treeSHA:       treeSHA,
		defaultBranch: "main",
		pushedAt:      "2020-01-01T00:00:00Z",
		files: map[string]string{
			"infra/main.tf":            tfBackendTF,
			"infra/insecure.tf":        derivationInsecureTF,
			"deploy/api.yaml":          derivationManifest,
			"docs/roles.md":            "deploys with arn:aws:iam::123456789012:role/hardcoded",
			".github/workflows/ci.yml": scaleWorkflow,
		},
		deniedFiles: map[string]bool{},
		oversized:   map[string]bool{},
		purls:       []string{"pkg:npm/left-pad@1.3.0"},
	}
}

// derivationEstate is a fake GitHub serving the repository listing, trees,
// file contents and SBOM reports, counting requests per repository.
type derivationEstate struct {
	mu       sync.Mutex
	repos    map[string]*derivationRepo
	trees    map[string]int
	contents map[string]int
	sboms    map[string]int
	// listTotal, when set, is the total_count the repository listing reports.
	listTotal *int
	srv       *httptest.Server
}

func newDerivationEstate(t *testing.T, repos map[string]*derivationRepo) *derivationEstate {
	t.Helper()
	e := &derivationEstate{repos: repos, trees: map[string]int{}, contents: map[string]int{}, sboms: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"ghs_installation_token"}`))
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		names := make([]string, 0, len(e.repos))
		for name := range e.repos {
			names = append(names, name)
		}
		sort.Strings(names)
		list := make([]map[string]any, 0, len(names))
		for _, name := range names {
			r := e.repos[name]
			list = append(list, map[string]any{
				"name": strings.TrimPrefix(name, "org/"), "full_name": name, "html_url": "https://gh/" + name,
				"visibility": "private", "language": "Go", "default_branch": r.defaultBranch, "pushed_at": r.pushedAt,
				"archived": r.archived,
			})
		}
		body := map[string]any{"repositories": list}
		if e.listTotal != nil {
			body["total_count"] = *e.listTotal
		}
		_ = json.NewEncoder(w).Encode(body)
	})
	mux.HandleFunc("GET /repos/{owner}/{name}/git/trees/{ref}", func(w http.ResponseWriter, req *http.Request) {
		name := req.PathValue("owner") + "/" + req.PathValue("name")
		e.mu.Lock()
		defer e.mu.Unlock()
		e.trees[name]++
		r := e.repos[name]
		if r.rateLimited {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.secondaryLimited {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.treeStatus != 0 {
			w.WriteHeader(r.treeStatus)
			return
		}
		paths := make([]string, 0, len(r.files))
		for p := range r.files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		entries := make([]map[string]string, 0, len(paths))
		for _, p := range paths {
			entries = append(entries, map[string]string{"path": p, "type": "blob"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sha": r.treeSHA, "tree": entries, "truncated": r.truncated})
	})
	mux.HandleFunc("GET /repos/{owner}/{name}/contents/{path...}", func(w http.ResponseWriter, req *http.Request) {
		name := req.PathValue("owner") + "/" + req.PathValue("name")
		e.mu.Lock()
		defer e.mu.Unlock()
		e.contents[name]++
		r := e.repos[name]
		if r.rateLimited {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		content, ok := r.files[req.PathValue("path")]
		if !ok || r.deniedFiles[req.PathValue("path")] {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.oversized[req.PathValue("path")] {
			_ = json.NewEncoder(w).Encode(contentResponse{Encoding: "none", Size: 2 * iacMaxFileBytes})
			return
		}
		_ = json.NewEncoder(w).Encode(contentResponse{Encoding: "base64", Size: len(content), Content: base64.StdEncoding.EncodeToString([]byte(content))})
	})
	mux.HandleFunc("GET /repos/{owner}/{name}/dependency-graph/sbom/{rest...}", func(w http.ResponseWriter, req *http.Request) {
		name := req.PathValue("owner") + "/" + req.PathValue("name")
		prefix := "https://" + req.Host + "/repos/" + name + "/dependency-graph/sbom/"
		e.mu.Lock()
		defer e.mu.Unlock()
		r := e.repos[name]
		switch rest := req.PathValue("rest"); {
		case rest == "generate-report":
			e.sboms[name]++
			if r.sbomDenied {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"sbom_url":%q}`, prefix+"fetch-report/"+sbomFixtureUUID)
		case strings.HasPrefix(rest, "fetch-report/"):
			w.Header().Set("Location", prefix+"fixture-report")
			w.WriteHeader(http.StatusFound)
		default:
			packages := make([]map[string]any, 0, len(r.purls))
			for _, purl := range r.purls {
				packages = append(packages, map[string]any{"externalRefs": []map[string]string{{"referenceType": "purl", "referenceLocator": purl}}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.3", "packages": packages})
		}
	})
	e.srv = httptest.NewUnstartedServer(mux)
	// Connections still handshaking when a test ends are not failures.
	e.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

func (e *derivationEstate) edit(fn func(repos map[string]*derivationRepo)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fn(e.repos)
}

// derivationCalls is how many tree, file-content and SBOM-generation requests
// one repository has received.
type derivationCalls struct{ trees, contents, sboms int }

func (e *derivationEstate) calls(repo string) derivationCalls {
	e.mu.Lock()
	defer e.mu.Unlock()
	return derivationCalls{trees: e.trees[repo], contents: e.contents[repo], sboms: e.sboms[repo]}
}

type fakeDerivationStore struct {
	mu      sync.Mutex
	entries map[string]repocache.Entry
	getErr  error
}

func newFakeDerivationStore() *fakeDerivationStore {
	return &fakeDerivationStore{entries: map[string]repocache.Entry{}}
}

func (s *fakeDerivationStore) Get(_ context.Context, connectorID, repo, kind string) (repocache.Entry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return repocache.Entry{}, false, s.getErr
	}
	e, ok := s.entries[connectorID+"|"+repo+"|"+kind]
	return e, ok, nil
}

func (s *fakeDerivationStore) Put(_ context.Context, e repocache.Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.StoredAt = time.Now()
	s.entries[e.ConnectorID+"|"+e.Repo+"|"+e.Kind] = e
	return nil
}

// ReconcileListing mirrors repocache.PGRepo: entries of a repository the
// listing no longer holds become one "departed" marker, and a marker goes
// when its repository is listed again or it is older than departedBefore.
func (s *fakeDerivationStore) ReconcileListing(_ context.Context, connectorID string, listed []string, departedBefore time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return nil, s.getErr
	}
	inListing := map[string]bool{}
	for _, name := range listed {
		inListing[name] = true
	}
	marker := func(repo string) string { return connectorID + "|" + repo + "|departed" }
	for key, e := range s.entries {
		if e.ConnectorID != connectorID || inListing[e.Repo] || e.Kind == "departed" {
			continue
		}
		if _, marked := s.entries[marker(e.Repo)]; !marked {
			s.entries[marker(e.Repo)] = repocache.Entry{ConnectorID: connectorID, Repo: e.Repo, Kind: "departed", StoredAt: time.Now()}
		}
		delete(s.entries, key)
	}
	var departed []string
	for key, e := range s.entries {
		if e.ConnectorID != connectorID || e.Kind != "departed" {
			continue
		}
		if inListing[e.Repo] || e.StoredAt.Before(departedBefore) {
			delete(s.entries, key)
			continue
		}
		departed = append(departed, e.Repo)
	}
	for _, name := range listed {
		key := connectorID + "|" + name + "|listed"
		if _, ok := s.entries[key]; !ok {
			s.entries[key] = repocache.Entry{ConnectorID: connectorID, Repo: name, Kind: "listed", StoredAt: time.Now()}
		}
	}
	sort.Strings(departed)
	return departed, nil
}

func (s *fakeDerivationStore) has(repo, kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.entries["conn-1|"+repo+"|"+kind]
	return ok
}

func (s *fakeDerivationStore) edit(repo, kind string, fn func(*repocache.Entry)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries["conn-1|"+repo+"|"+kind]
	fn(&e)
	s.entries["conn-1|"+repo+"|"+kind] = e
}

// derivationSync runs one Collect against the estate with TF-state ingest
// wired, and returns the result in a comparable form: rows sorted, and the
// observation timestamps every sync re-stamps cleared.
func derivationSync(t *testing.T, e *derivationEstate, store DerivationStore, cfg map[string]string, state *fakeTFStateReader) collect.Result {
	t.Helper()
	c := newTestCollector(e.srv)
	if store != nil {
		c.SetDerivationStore(store)
	}
	if state != nil {
		c.SetTFStateAWS(state, nil, fakeConn("aws-conn", true, nil))
	}
	res, err := c.Collect(context.Background(), cfg)
	require.NoError(t, err)
	for i := range res.Assets {
		res.Assets[i].DiscoveredAt, res.Assets[i].LastSeen = time.Time{}, time.Time{}
	}
	for i := range res.Findings {
		res.Findings[i].DetectedAt = time.Time{}
	}
	sort.Slice(res.Assets, func(i, j int) bool { return res.Assets[i].ID < res.Assets[j].ID })
	sort.Slice(res.Findings, func(i, j int) bool { return res.Findings[i].ID < res.Findings[j].ID })
	sort.Slice(res.Edges, func(i, j int) bool { return jsonString(res.Edges[i]) < jsonString(res.Edges[j]) })
	return res
}

func derivationConfig(t *testing.T) map[string]string {
	cfg := validConfig(t)
	cfg[collect.ConnectorIDConfigKey] = "conn-1"
	cfg["tfstate_aws_account_id"] = "123456789012"
	return cfg
}

func derivationState() *fakeTFStateReader {
	return &fakeTFStateReader{data: map[string][]byte{"state-bucket/org/repo/terraform.tfstate": []byte(tfStateJSON)}}
}

func assetTypes(res collect.Result, repo string) map[string]int {
	out := map[string]int{}
	for _, a := range res.Assets {
		if a.Metadata["repo"] == repo {
			out[a.Type]++
		}
	}
	return out
}

func TestUnchangedTreeIsServedFromTheStoredDerivation(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	state := derivationState()

	// The control is a collector with no store: what a full read returns.
	control := derivationSync(t, estate, nil, cfg, derivationState())
	types := assetTypes(control, "org/app")
	for _, typ := range []string{"declared_k8s_workload", "declared_cloud_identity", "declared_image_build", "declared_tf_resource", "declared_ci_access", "github_workflow"} {
		require.NotZero(t, types[typ], "fixture must produce %s", typ)
	}
	require.NotEmpty(t, control.Findings)
	require.NotEmpty(t, control.Edges)

	first := derivationSync(t, estate, store, cfg, state)
	require.Equal(t, control, first)
	before := estate.calls("org/app")
	stateReads := len(state.readOrder)

	second := derivationSync(t, estate, store, cfg, state)

	after := estate.calls("org/app")
	require.Equal(t, before.contents, after.contents, "an unchanged tree must not fetch any file")
	require.Equal(t, before.sboms, after.sboms, "an unchanged tree must not regenerate the SBOM")
	require.Equal(t, before.trees+1, after.trees, "the tree listing is the one request an unchanged repository costs")
	require.Equal(t, control, second, "a served derivation must be exactly what a full read returns")
	require.Greater(t, len(state.readOrder), stateReads, "Terraform state changes without the tree changing, so it is read every sync")
}

func TestStoredDerivationFollowsStateOutsideTheRepository(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	state := derivationState()
	first := derivationSync(t, estate, store, cfg, state)
	require.NotZero(t, assetTypes(first, "org/app")["declared_tf_resource"])
	before := estate.calls("org/app")

	// A `terraform destroy` empties the state; the repository is untouched.
	state.data["state-bucket/org/repo/terraform.tfstate"] = []byte(`{"resources":[]}`)
	second := derivationSync(t, estate, store, cfg, state)

	require.Equal(t, before.contents, estate.calls("org/app").contents)
	require.Zero(t, assetTypes(second, "org/app")["declared_tf_resource"])
	require.Equal(t, assetTypes(first, "org/app")["declared_k8s_workload"], assetTypes(second, "org/app")["declared_k8s_workload"])
}

func TestChangedTreeIsReadAgain(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	before := estate.calls("org/app")

	estate.edit(func(repos map[string]*derivationRepo) {
		repos["org/app"].treeSHA = "tree-2"
		repos["org/app"].files["deploy/worker.yaml"] = strings.ReplaceAll(derivationManifest, "name: api", "name: worker")
		repos["org/app"].purls = []string{"pkg:npm/left-pad@1.3.0", "pkg:npm/chalk@5.0.0"}
	})
	second := derivationSync(t, estate, store, cfg, derivationState())

	after := estate.calls("org/app")
	require.Greater(t, after.contents, before.contents)
	require.Equal(t, before.sboms+1, after.sboms)
	require.Equal(t, assetTypes(first, "org/app")["declared_k8s_workload"]+1, assetTypes(second, "org/app")["declared_k8s_workload"])
	require.Equal(t, derivationSync(t, estate, nil, cfg, derivationState()), second)

	// The new tree is now the stored one.
	settled := estate.calls("org/app")
	require.Equal(t, second, derivationSync(t, estate, store, cfg, derivationState()))
	require.Equal(t, settled.contents, estate.calls("org/app").contents)
}

func TestIncompleteReadIsNotStoredAndIsRetried(t *testing.T) {
	for name, degrade := range map[string]func(*derivationRepo){
		"file read failed": func(r *derivationRepo) { r.deniedFiles["deploy/api.yaml"] = true },
		"tree truncated":   func(r *derivationRepo) { r.truncated = true },
		"workflow file cap exceeded": func(r *derivationRepo) {
			for i := range workflowMaxFiles {
				r.files[fmt.Sprintf(".github/workflows/extra-%02d.yml", i)] = "on: push\njobs: {}\n"
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
			cfg := derivationConfig(t)
			store := newFakeDerivationStore()
			estate.edit(func(repos map[string]*derivationRepo) { degrade(repos["org/app"]) })

			derivationSync(t, estate, store, cfg, derivationState())
			require.False(t, store.has("org/app", derivationSources), "an incomplete read must not be stored as the repository's content")

			// The same tree SHA, now fully readable.
			estate.edit(func(repos map[string]*derivationRepo) { repos["org/app"] = newDerivationRepo("tree-1") })
			before := estate.calls("org/app")
			second := derivationSync(t, estate, store, cfg, derivationState())

			require.Greater(t, estate.calls("org/app").contents, before.contents, "the previous incomplete read must be retried")
			require.Equal(t, derivationSync(t, estate, nil, cfg, derivationState()), second)
			require.True(t, store.has("org/app", derivationSources))
		})
	}
}

func TestUnusableStoredDerivationFallsBackToAFullRead(t *testing.T) {
	for name, breakIt := range map[string]func(*derivationEstate, *fakeDerivationStore){
		"store read fails": func(_ *derivationEstate, s *fakeDerivationStore) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.getErr = errors.New("postgres unavailable")
		},
		"derivation version differs": func(_ *derivationEstate, s *fakeDerivationStore) {
			s.edit("org/app", derivationSources, func(e *repocache.Entry) { e.Version = derivationVersion - 1 })
			s.edit("org/app", derivationSBOM, func(e *repocache.Entry) { e.Version = derivationVersion - 1 })
		},
		"payload undecodable": func(_ *derivationEstate, s *fakeDerivationStore) {
			s.edit("org/app", derivationSources, func(e *repocache.Entry) { e.Payload = []byte(`{"Assets":`) })
			s.edit("org/app", derivationSBOM, func(e *repocache.Entry) { e.Payload = []byte(`[`) })
		},
		"default branch changed": func(estate *derivationEstate, _ *fakeDerivationStore) {
			estate.edit(func(repos map[string]*derivationRepo) { repos["org/app"].defaultBranch = "trunk" })
		},
	} {
		t.Run(name, func(t *testing.T) {
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
			cfg := derivationConfig(t)
			store := newFakeDerivationStore()
			derivationSync(t, estate, store, cfg, derivationState())
			require.True(t, store.has("org/app", derivationSources))
			require.True(t, store.has("org/app", derivationSBOM))

			breakIt(estate, store)
			before := estate.calls("org/app")
			second := derivationSync(t, estate, store, cfg, derivationState())

			after := estate.calls("org/app")
			require.Greater(t, after.contents, before.contents, "files must be read again")
			require.Equal(t, before.sboms+1, after.sboms, "the SBOM must be read again")
			require.Equal(t, derivationSync(t, estate, nil, cfg, derivationState()), second)
			require.NotZero(t, assetTypes(second, "org/app")["declared_k8s_workload"], "a repository must never come back empty because its stored rows could not be used")
		})
	}
}

func TestOnlyChangedRepositoriesAreReadInAMixedConnector(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{
		"org/a": newDerivationRepo("tree-a"), "org/b": newDerivationRepo("tree-b"), "org/c": newDerivationRepo("tree-c"),
	})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	derivationSync(t, estate, store, cfg, derivationState())
	before := map[string]derivationCalls{}
	for _, name := range []string{"org/a", "org/b", "org/c"} {
		before[name] = estate.calls(name)
	}

	estate.edit(func(repos map[string]*derivationRepo) {
		repos["org/b"].treeSHA = "tree-b2"
		repos["org/b"].files["deploy/worker.yaml"] = strings.ReplaceAll(derivationManifest, "name: api", "name: worker")
	})
	second := derivationSync(t, estate, store, cfg, derivationState())

	for _, name := range []string{"org/a", "org/c"} {
		require.Equal(t, before[name].contents, estate.calls(name).contents, "%s is unchanged", name)
		require.Equal(t, before[name].sboms, estate.calls(name).sboms, "%s is unchanged", name)
	}
	require.Greater(t, estate.calls("org/b").contents, before["org/b"].contents)
	require.Equal(t, before["org/b"].sboms+1, estate.calls("org/b").sboms)
	require.Equal(t, derivationSync(t, estate, nil, cfg, derivationState()), second, "the result is the union of served and re-read repositories")
	require.Equal(t, 2, assetTypes(second, "org/b")["declared_k8s_workload"])
	require.Equal(t, 1, assetTypes(second, "org/a")["declared_k8s_workload"])
}

func TestSBOMDerivationIsStoredOnlyWhenSettledAndExpires(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()

	// GitHub builds the dependency graph after the push, so an SBOM read this
	// soon may still describe the previous tree.
	estate.edit(func(repos map[string]*derivationRepo) {
		repos["org/app"].pushedAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	})
	derivationSync(t, estate, store, cfg, derivationState())
	require.True(t, store.has("org/app", derivationSources))
	require.False(t, store.has("org/app", derivationSBOM))
	before := estate.calls("org/app")
	derivationSync(t, estate, store, cfg, derivationState())
	require.Equal(t, before.contents, estate.calls("org/app").contents)
	require.Equal(t, before.sboms+1, estate.calls("org/app").sboms, "an unsettled SBOM is read again")

	estate.edit(func(repos map[string]*derivationRepo) { repos["org/app"].pushedAt = "2020-01-01T00:00:00Z" })
	derivationSync(t, estate, store, cfg, derivationState())
	require.True(t, store.has("org/app", derivationSBOM))
	before = estate.calls("org/app")
	derivationSync(t, estate, store, cfg, derivationState())
	require.Equal(t, before.sboms, estate.calls("org/app").sboms)

	// Dependency submissions change the SBOM with no push at all.
	store.edit("org/app", derivationSBOM, func(e *repocache.Entry) { e.StoredAt = time.Now().Add(-2*sbomMaxAge - time.Minute) })
	derivationSync(t, estate, store, cfg, derivationState())
	require.Equal(t, before.sboms+1, estate.calls("org/app").sboms, "a stored SBOM past its maximum age is read again")
}

func TestUnavailableSBOMDoesNotForceFileReads(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.sbomDenied = true
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, derivationState())
	require.Empty(t, first.PartialReasons, "a repository without the dependency graph is not waiting to be read, so it does not keep the sync partial")
	require.Equal(t, coverageNotEnabled, assetMeta(first, "org/app", "sbom_coverage"), "not enabled is its own coverage, never unknown or complete")
	before := estate.calls("org/app")

	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Equal(t, before.contents, estate.calls("org/app").contents)
	require.Equal(t, before.sboms, estate.calls("org/app").sboms, "a failed SBOM read is retried only after its delay")
	require.False(t, store.has("org/app", derivationSBOM), "a failed SBOM read is never stored as an empty one")
	require.Equal(t, first, second, "a repository inside its not-enabled delay keeps reporting not_enabled")

	store.edit("org/app", derivationSBOMState, func(e *repocache.Entry) {
		e.Payload = []byte(`{"at":"2020-01-01T00:00:00Z","until":"2020-01-01T00:00:00Z"}`)
	})
	derivationSync(t, estate, store, cfg, derivationState())
	require.Equal(t, before.sboms+1, estate.calls("org/app").sboms, "the failed read is retried once its delay has passed")
}

func TestDerivationReadWithoutTFStateIsNotServedOnceItIsWired(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	store := newFakeDerivationStore()
	first := derivationSync(t, estate, store, cfg, nil)
	require.Zero(t, assetTypes(first, "org/app")["declared_tf_resource"])
	before := estate.calls("org/app")

	second := derivationSync(t, estate, store, cfg, derivationState())

	require.Greater(t, estate.calls("org/app").contents, before.contents, "Terraform inputs were never parsed, so the files are read again")
	require.NotZero(t, assetTypes(second, "org/app")["declared_tf_resource"])
}

func TestCollectWithoutAConnectorIDStoresNothing(t *testing.T) {
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": newDerivationRepo("tree-1")})
	cfg := derivationConfig(t)
	delete(cfg, collect.ConnectorIDConfigKey)
	store := newFakeDerivationStore()

	derivationSync(t, estate, store, cfg, derivationState())

	require.Empty(t, store.entries)
}

func TestStoreDerivationRefusesRowsThatDoNotSurviveEncoding(t *testing.T) {
	store := newFakeDerivationStore()
	cache := derivationCache{store: store, connectorID: "conn-1"}
	r := repo{FullName: "org/app", DefaultBranch: "main"}

	storeDerivation(t.Context(), cache, r, derivationSources, "tree-1", sourceDerivation{
		Assets: []asset.Asset{{ID: "a", Metadata: map[string]string{"name": "bad\xffbytes"}}},
	})
	require.False(t, store.has("org/app", derivationSources), "JSON would rewrite the invalid byte, and the served row would differ from a fresh read")

	storeDerivation(t.Context(), cache, r, derivationSources, "", sourceDerivation{})
	require.False(t, store.has("org/app", derivationSources), "a derivation with no tree SHA has nothing to be matched against")

	storeDerivation(t.Context(), cache, r, derivationSources, "tree-1", sourceDerivation{
		Assets: []asset.Asset{{ID: "a", Metadata: map[string]string{"name": "ok"}}},
	})
	require.True(t, store.has("org/app", derivationSources))
}

func TestFileReadCompletenessSeparatesSkipsFromFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		respond  func(http.ResponseWriter)
		complete bool
	}{
		"read":           {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"encoding":"base64","content":"b2s="}`)) }, true},
		"too large":      {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"encoding":"none","content":"","size":2000000}`)) }, true},
		"denied":         {func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, false},
		"malformed":      {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"content":`)) }, false},
		"invalid base64": {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"encoding":"base64","content":"!!!"}`)) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tc.respond(w) }))
			defer srv.Close()
			c := New()
			c.client = srv.Client()
			ctx, reads := withRepositoryReadCache(t.Context())
			defer reads.close()

			c.fetchFileContent(ctx, srv.URL, "token", repo{FullName: "org/repo", DefaultBranch: "main"}, "a.yml")

			_, complete := reads.observed()
			require.Equal(t, tc.complete, complete)
		})
	}
}

func TestTreeThatMovesMidReadIsIncomplete(t *testing.T) {
	_, reads := withRepositoryReadCache(t.Context())
	defer reads.close()

	reads.observeTree("tree-1")
	reads.observeTree("tree-1")
	sha, complete := reads.observed()
	require.Equal(t, "tree-1", sha)
	require.True(t, complete)

	reads.observeTree("tree-2")
	_, complete = reads.observed()
	require.False(t, complete, "rows read across two trees belong to neither")
}

// derivationInputsPin is the digest of the files whose changes can alter what
// is derived from the same repository content. When this test fails, decide
// whether derivationVersion must be bumped (see its comment), then set the pin
// to the digest the failure prints.
const derivationInputsPin = "a3f3e60524572219"

func TestDerivationInputsPinned(t *testing.T) {
	var files []string
	for _, pattern := range []string{"../iac/*.go", "../../scanner/iac/*.go"} {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		require.NotEmpty(t, matches, pattern)
		files = append(files, matches...)
	}
	files = append(files, "iac.go", "k8s_ingest.go", "identity_harvest.go", "image_harvest.go", "image_evidence.go", "workflow_ingest.go",
		"tfstate_ingest.go", "sbom.go", "sbom_report.go", "repository_sources.go", "repository_derivation.go", "repository_read_cache.go",
		"source_coverage.go", "../../pkgversion/exact.go")
	sort.Strings(files)
	sum := sha256.New()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		content, err := os.ReadFile(file)
		require.NoError(t, err)
		fmt.Fprintf(sum, "%s %d\n", file, len(content))
		sum.Write(content)
	}
	require.Equal(t, derivationInputsPin, hex.EncodeToString(sum.Sum(nil)[:8]),
		"a file that decides what is derived from a repository changed: bump derivationVersion if the same content can now derive different rows, then update derivationInputsPin")
}

func assetMeta(res collect.Result, id, key string) string {
	for _, a := range res.Assets {
		if a.ID == id {
			return a.Metadata[key]
		}
	}
	return ""
}
