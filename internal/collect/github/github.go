// Package github collects repositories from a GitHub App installation. Each
// repo becomes an asset; collection authenticates as the App, exchanges its JWT
// for an installation token, and pages the installation's repositories.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/knowledge/contextfile"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const (
	defaultBaseURL = "https://api.github.com"
	httpTimeout    = 30 * time.Second
	perPage        = 100
)

// maxPages bounds every paginated GitHub list in this package (repos, GHAS
// alerts, ...) at 5,000 items (perPage * maxPages) — a generous ceiling, but a
// hard one: a self-host with a larger org than that silently truncates its
// inventory past it with no way to raise it, short of GITHUB_MAX_PAGES. Read
// once at process start, not per-connector: unlike cfg["base_url"], this
// isn't something one connector needs different from another.
var maxPages = envIntOr("GITHUB_MAX_PAGES", 50)

func envIntOr(key string, fallback int) int {
	if n, err := strconv.Atoi(os.Getenv(key)); err == nil && n > 0 {
		return n
	}
	return fallback
}

// Collector implements collect.Collector for GitHub. It is shared across
// concurrent sync workers, so Collect keeps its per-call state (the
// connector's base URL, token and installation) in locals and ctx, never on
// the receiver. The one thing the receiver keeps across calls is the ETag
// store, partitioned by installation (conditional.go).
type Collector struct {
	client *http.Client
	// sbomWait is a test clock seam; nil uses a context-aware timer.
	sbomWait func(context.Context, time.Duration) error
	// sourcesStop is a test seam for sbomReserve; nil uses it.
	sourcesStop func(context.Context, time.Time) (time.Time, bool)
	// baseURL is the default endpoint; a connector may override it per call via
	// cfg["base_url"] (GHES). Tests set it directly. It is never mutated by Collect.
	baseURL string
	// manifestTree lists candidate manifest file paths for a repo (default-branch
	// tree, *.yaml/*.yml, fixture paths skipped). Seam for tests.
	manifestTree func(ctx context.Context, baseURL, token string, r repo) []string
	// manifestFile fetches one file's content. Seam for tests; defaults to fetchFileContent.
	manifestFile func(ctx context.Context, baseURL, token string, r repo, path string) (string, bool)
	// sourceScanConcurrency bounds how many repositories' source scans run at
	// once; New sets workflowConcurrency.
	sourceScanConcurrency int
	// workflowTree lists a repo's .github/workflows/*.{yml,yaml} blob paths
	// (default-branch tree, capped). Seam for tests.
	workflowTree func(ctx context.Context, baseURL, token string, r repo) ([]string, bool)
	// workflowFile fetches one file's content. Seam for tests; defaults to fetchFileContent.
	workflowFile func(ctx context.Context, baseURL, token string, r repo, path string) (string, bool)
	// tfStateFiles fetches a repo's *.tf file contents (filename -> content).
	// Seam for tests; defaults to fetchTerraformFiles (shared with collectIaC).
	tfStateFiles func(ctx context.Context, baseURL, token string, r repo) map[string]string
	// tfStateObj reads Terraform state objects from S3 (live AWS capability).
	// nil by default — TF-state ingest is a clean no-op until wired via
	// SetTFStateAWS (cmd/graph/worker.go passes the shared mcp.LiveAWSCallerImpl).
	tfStateObj tfStateReader
	// tfStateConn resolves an AWS account id to the connector that can read it.
	// nil by default; see tfStateObj.
	tfStateConn connByAccount
	// tfStateBucketAcct resolves a state bucket to ITS OWN AWS account id (the
	// s3_bucket asset's AccountID), so each bucket is read from the right
	// account rather than a single operator-configured one
	// (multi-account). nil by default — collectTFState then falls back to the
	// cfg["tfstate_aws_account_id"] single-account path. See SetTFStateAWS.
	tfStateBucketAcct bucketAccountResolver
	// harvestFiles returns the contents of a repo's candidate files, up to the
	// fetch cap (path -> content). Seam for tests; defaults to fetchHarvestFiles.
	harvestFiles func(ctx context.Context, baseURL, token string, r repo) map[string]string
	// priorRepoMeta returns the stored metadata of github_repo assets by ID, so
	// a repo whose CODEOWNERS read failed this sweep keeps its stored rules.
	// nil by default (nothing is carried forward); see SetPriorRepoMetadata.
	priorRepoMeta priorRepoMetadata
	// derivations stores each repository's derived rows by tree SHA. nil by
	// default (every repository is read in full); see SetDerivationStore.
	derivations DerivationStore
	// parseContext turns a repo's context file into claims. nil by default: no
	// context file is read; see SetContextFileParser.
	parseContext func(repo, text string) contextfile.Result
	// imageTags lists the images whose commit-shaped tags are checked against
	// the installation's commits. nil by default; see SetImageTagCandidates.
	imageTags imageTagCandidates
	// etags keeps small GET bodies with their ETags across sweeps, one cache
	// per installation, so an unchanged resource is asked for conditionally
	// (conditional.go). nil sends every request unconditionally.
	etags *etagStore
}

// priorRepoMetadata returns stored repo asset metadata keyed by repo ID
// (full name). Repos with no stored asset are absent.
type priorRepoMetadata func(ctx context.Context, repoIDs []string) (map[string]map[string]string, error)

// SetPriorRepoMetadata wires the stored-metadata lookup collectCodeowners uses
// to keep an unread repo's rules (cmd/graph/worker.go passes a closure over
// asset.Service.ByIDs).
func (c *Collector) SetPriorRepoMetadata(fn priorRepoMetadata) {
	c.priorRepoMeta = fn
}

// SetContextFileParser wires what reads a .vulngraph/context.yaml into claims
// (cmd/graph/worker.go passes note.ParseContextFile, which knows what a valid
// claim is). Without it no context file is read and no repo asset states one.
func (c *Collector) SetContextFileParser(fn func(repo, text string) contextfile.Result) {
	c.parseContext = fn
}

// SetTFStateAWS wires the live S3 GetObject capability, the per-bucket
// account resolver, and the account→connector resolver that TF-state ingest
// needs. All are nil until this is called — cmd/graph/worker.go
// calls it once at startup with the shared mcp.LiveAWSCallerImpl, a closure
// over asset.Service.ByIDs, and connector.Service.ConnectorByAccountID. Left
// unwired (e.g. in tests that don't exercise it), collectTFState is a clean
// no-op (or falls back to the cfg-account path if only bucketAcct is nil).
func (c *Collector) SetTFStateAWS(obj tfStateReader, bucketAcct bucketAccountResolver, conn connByAccount) {
	c.tfStateObj = obj
	c.tfStateBucketAcct = bucketAcct
	c.tfStateConn = conn
}

func New() *Collector {
	c := &Collector{client: safenet.New(httpTimeout), baseURL: defaultBaseURL, sourceScanConcurrency: workflowConcurrency, etags: newETagStore()}
	c.manifestTree = c.listManifestPaths
	c.manifestFile = c.fetchFileContent
	c.workflowTree = c.workflowPathsChecked
	c.workflowFile = c.fetchFileContent
	c.tfStateFiles = c.fetchTerraformFiles
	c.harvestFiles = c.fetchHarvestFiles
	return c
}

// checkBaseURL requires a connector-supplied GHES base_url to be https: the
// App JWT and installation token ride every request. Plain http is allowed
// only to a loopback host (local testing).
func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid base_url")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("base_url must not contain credentials, query parameters or a fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("base_url must use https")
}

// canReadBranchRules reports whether the token's permissions include the
// Administration grant branch protection and rulesets are read with.
// GitHub's administration permission is only read or write; any other value,
// "admin" included, is not accepted and leaves the rules unknown.
func canReadBranchRules(permissions map[string]string) bool {
	level := permissions["administration"]
	return level == "read" || level == "write"
}

// Collect authenticates with the App credentials in cfg and returns one asset
// per repository the installation can see: the split sweep (scoped.go) with a
// single part.
func (c *Collector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	part, err := c.collectPart(ctx, cfg, wholeSweep)
	if err != nil {
		return collect.Result{}, err
	}
	return c.join(ctx, []collect.Part{part}, nil)
}

// sweep reads what sel selects: the installation-wide reads, a set of
// repositories, or both (wholeSweep). What rests on every repository having
// been read (the installation's listings claimed complete) is join's; sweep
// leaves what join needs for it in carry.
func (c *Collector) sweep(ctx context.Context, cfg map[string]string, sel unitSelection, carry *partCarry) (collect.Result, error) {
	appID := cfg["app_id"]
	installationID := cfg["installation_id"]
	baseURL := c.baseURL
	if base := cfg["base_url"]; base != "" {
		if err := checkBaseURL(base); err != nil {
			return collect.Result{}, fmt.Errorf("Collect: %w", err)
		}
		baseURL = base
	}

	jwtToken, err := appJWT(appID, cfg["private_key_pem"])
	if err != nil {
		return collect.Result{}, fmt.Errorf("Collect: %w", err)
	}
	ctx = withETagScope(ctx, baseURL, installationID)
	credential, err := c.installationTokenInfo(ctx, baseURL, installationID, jwtToken)
	if err != nil {
		return collect.Result{}, fmt.Errorf("Collect: %w", err)
	}
	instToken := credential.Token
	phases := newSweepPhases()
	listCtx, listed := phases.phase(ctx, "repos")
	repos, reposPartial, err := c.listRepos(listCtx, baseURL, instToken)
	listed()
	if err != nil {
		return collect.Result{}, fmt.Errorf("Collect: %w", err)
	}
	defer func() { phases.log(ctx, instToken, len(repos)) }()
	all := sweepOrder(cfg, repos)
	repos = sel.of(all)
	carry.Installation, carry.InstallationID, carry.ReposPartial, carry.RepoCount = sel.installation, installationID, reposPartial, len(all)
	if sel.installation {
		carry.Repos = repoNames(all)
	}

	// Image tags that are commits: checked before the source scan, which is
	// what runs out of time, and independent of it — commit search reaches
	// every repository the installation can see, read or not.
	var imageCommits []asset.Asset
	if sel.installation {
		imageCommits = c.collectImageCommits(ctx, baseURL, instToken, cfg[collect.ConnectorIDConfigKey], all, reposPartial, time.Now())
	}

	priorIDs := []string{visibilityID(baseURL, "inventory", installationID)}
	for _, r := range repos {
		priorIDs = append(priorIDs, r.FullName)
	}
	reads := c.readInstallation(ctx, phases, baseURL, jwtToken, credential, installationID, repos, all, sel.installation, reposPartial, cfg, priorIDs)
	if len(reads.panicked) > 0 {
		return collect.Result{}, fmt.Errorf("Collect: sweep phases panicked: %v", reads.panicked)
	}
	ghasFindings, ghasClosed, causes, alertCov := reads.ghas.findings, reads.ghas.closed, reads.ghasCauses, reads.alertCov
	causes.other = causes.other || reposPartial
	branchProtection, reviews, ruleStates := reads.branchProtection, reads.reviews, reads.ruleStates
	repoSettings, codeowners, codeownersFile, contextFiles := reads.repoSettings, reads.codeowners, reads.codeownersFile, reads.contextFiles
	if ctx.Err() != nil {
		// No SBOM was read; the cut's own note says why the part is short.
		carry.Cut, carry.SBOM = true, &sbomCarry{}
		early := earlyCutResult(repos, reads.ghasRead, reads.ghas, causes)
		if sel.split() && sel.installation {
			early.UnreadScopes = append(early.UnreadScopes, installationID)
		}
		return early, nil
	}
	if reads.priorErr != nil {
		return collect.Result{}, fmt.Errorf("Collect: prior GitHub visibility: %w", reads.priorErr)
	}
	prior, appInventory, orgs := reads.prior, reads.apps, reads.orgs

	// CI workflow IaC, Terraform, manifests and the harvest (the repository
	// sources), and each repository's SBOM, which yields package assets and
	// repo→package depends_on edges.
	cache := derivationCache{store: c.derivations, connectorID: cfg[collect.ConnectorIDConfigKey], heads: reads.heads}
	repoReads := c.readRepositories(ctx, phases, baseURL, instToken, repos, prior, appInventory, cfg["tfstate_aws_account_id"], cache)
	sources, cutPhase := repoReads.sources, repoReads.cutPhase
	if sources.Failed {
		return collect.Result{}, fmt.Errorf("Collect: repository source scan panicked")
	}
	if repoReads.sbomPanicked {
		return collect.Result{}, fmt.Errorf("Collect: sbom phase panicked")
	}
	pkgAssets, edges, sbomCoverage, sbomRollup := repoReads.pkgAssets, repoReads.pkgEdges, repoReads.sbomCoverage, repoReads.sbomRollup
	carry.SBOM = sbomRollup.carry()
	if reason := sbomRollup.reason(); reason != "" {
		log.FromContext(ctx).Warn().Int("read", sbomRollup.read).Int("deferred", sbomRollup.skipped).
			Int("rate_limited", sbomRollup.rateLimited).Int("not_enabled", sbomRollup.notEnabled).
			Int("failed", sbomRollup.failed).Int("backoff", sbomRollup.backoff).Msg("github: sbom sweep left repositories unread")
		if sbomRollup.gap() {
			causes.gap(reason)
		} else {
			causes.budget(reason)
		}
	}
	workflows := sources.Workflows
	for i := range appInventory.Assets {
		if appInventory.Assets[i].ID == appInventory.ID {
			appInventory.Assets[i].Metadata["collector_token_scope"] = "configured_installation_default"
			appInventory.Assets[i].Metadata["collector_token_permissions"] = jsonString(credential.Permissions)
			appInventory.Assets[i].Metadata["collector_token_repository_selection"] = credential.RepositorySelection
		}
	}

	now := time.Now()
	assets := make([]asset.Asset, 0, len(repos)+len(pkgAssets))
	for _, r := range repos {
		meta := map[string]string{
			"visibility":     r.Visibility,
			"is_fork":        strconv.FormatBool(r.Fork),
			"is_template":    strconv.FormatBool(r.IsTemplate),
			"sbom_coverage":  sbomCoverage[r.FullName],
			"archived":       strconv.FormatBool(r.Archived),
			"language":       r.Language,
			"default_branch": r.DefaultBranch,
		}
		if r.PushedAt != "" {
			meta["pushed_at"] = r.PushedAt
		}
		for k, v := range workflows.Metadata[r.FullName] {
			meta[k] = v
		}
		for k, v := range sourceCoverageMetadata(sources.Coverage[r.FullName]) {
			meta[k] = v
		}
		for k, v := range iacPostureMetadata(sources.Coverage[r.FullName], sources.IaCPosture[r.FullName]) {
			meta[k] = v
		}
		meta["app_inventory_coverage"] = appInventory.Snapshot.Coverage
		if len(appInventory.Snapshot.MissingPermissions) > 0 {
			meta["app_inventory_missing_permissions"] = jsonString(appInventory.Snapshot.MissingPermissions)
		}
		// Absent = we never observed the branch's protection state. Writing
		// "disabled" there would turn a missing App permission into a flood of false findings.
		if bp, ok := branchProtection[r.FullName]; ok {
			meta["branch_protection"] = bp
		}
		br, rulesObserved := ruleStates[r.FullName]
		if rulesObserved {
			maps.Copy(meta, br.Metadata())
		}
		if rr, ok := reviews[r.FullName]; ok {
			maps.Copy(meta, rr.Metadata())
			maps.Copy(meta, branchPosture(rr, br, rulesObserved))
		}
		if r.AllowForking != nil {
			meta[metaAllowForking] = strconv.FormatBool(*r.AllowForking)
		}
		maps.Copy(meta, r.idMetadata())
		maps.Copy(meta, repoSettings[r.FullName])
		maps.Copy(meta, alertCov.metadata(r, repoSettings[r.FullName], prior[r.FullName], now))
		if co, ok := codeowners[r.FullName]; ok {
			meta[asset.MetaCodeowners] = co
		}
		if state, ok := codeownersFile[r.FullName]; ok {
			meta[asset.MetaCodeownersFile] = state
		}
		for k, v := range contextFiles[r.FullName] {
			meta[k] = v
		}
		assets = append(assets, asset.Asset{
			ID:           r.FullName,
			Name:         r.Name,
			Type:         "github_repo",
			Provider:     asset.ProviderGitHub,
			Region:       "global",
			Endpoint:     r.HTMLURL,
			Metadata:     meta,
			DiscoveredAt: now,
			LastSeen:     now,
		})
	}
	assets = append(assets, pkgAssets...)
	assets = append(assets, sources.Assets...)
	assets = append(assets, workflows.Assets...)
	// A batch reads the App inventory only for its repositories' coverage
	// stamp; the installation's part emits it.
	if sel.installation {
		assets = append(assets, appInventory.Assets...)
		assets = append(assets, imageCommits...)
		edges = append(edges, appInventory.Edges...)
		assets = append(assets, orgs.Assets...)
		edges = append(edges, orgs.Edges...)
	}
	edges = append(edges, workflows.Edges...)
	findings := append(ghasFindings, sources.Findings...)
	findings = append(findings, workflows.Findings...)
	// reposPartial: the repo list paged out early (rate-limit/5xx), so repos on
	// the un-fetched pages are missing from Assets — mark the result partial so
	// the sync worker does not mistake them for deleted.
	partial := reposPartial || len(causes.reasons) > 0
	result := collect.Result{Assets: assets, Edges: edges, Findings: findings, Partial: partial, PartialReasons: causes.reasons,
		BudgetOnly: partial && !causes.other, ClosedFindings: ghasClosed}
	result.ClosedFindings = append(result.ClosedFindings, workflowClosures(baseURL, repos, prior, workflows, appInventory)...)

	// Only authoritative complete listings license retirement. A repository's
	// own listings are claimed here; the installation's, which rest on every
	// repository's part, are join's (installationClaims).
	markIaCScanComplete(&result, repos, sources.Coverage, sources.Findings)
	for _, r := range repos {
		result.UndecidedFindings = append(result.UndecidedFindings, sources.IaCPosture[r.FullName].Undecided...)
	}
	if !reposPartial {
		markDeclaredComplete(&result, repos, sources.Coverage, sources.Assets)
		if sel.installation {
			markDepartedComplete(&result, cache.departed(ctx, all))
		}
	}
	markWorkflowsComplete(&result, repos, workflows)
	carry.WorkflowsComplete, carry.WorkflowCounts, carry.WorkflowAssets = workflows.Complete, countByType(workflows.Assets), len(workflows.Assets)
	carry.AppCoverage = appInventory.Snapshot.Coverage
	if sel.installation {
		carry.AppInstallations = len(appInventory.Snapshot.Installations)
		carry.Orgs, carry.PATs, carry.PATsComplete = orgScopeCount(orgs.Assets, "github_org"), orgScopeCount(orgs.Assets, "github_pat"), orgs.PATsComplete
	}
	if ctx.Err() != nil || repoReads.sourcesCut {
		// The collection deadline (or a cancellation, or the time held back for
		// the SBOM reads) ended the sweep: keep what it read through every
		// phase, and say what it did not.
		read := readRepos(repos, sources.Read)
		closures := append(slices.Clone(ghasClosed), workflowClosures(baseURL, read, prior, workflows, appInventory)...)
		carry.Cut = true
		cut := cutResult(result, repos, sources.Read, closures, cutPhase)
		if sel.split() && sel.installation {
			cut.UnreadScopes = append(cut.UnreadScopes, installationID)
		}
		return cut, nil
	}
	result.ReadScopes = repoNames(repos)
	if sel.split() && sel.installation {
		result.ReadScopes = append(result.ReadScopes, installationID)
	}
	return result, nil
}

type installationCredential struct {
	Token               string            `json:"token"`
	Permissions         map[string]string `json:"permissions"`
	RepositorySelection string            `json:"repository_selection"`
	ExpiresAt           time.Time         `json:"expires_at"`
}

// tokenScope narrows an installation token to one repo and a permission set.
type tokenScope struct {
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

func (c *Collector) installationTokenInfo(ctx context.Context, baseURL, installationID, jwtToken string) (installationCredential, error) {
	return c.installationTokenScoped(ctx, baseURL, installationID, jwtToken, nil)
}

// installationTokenScoped mints an installation token limited to scope; a nil
// scope is the installation's full grant.
func (c *Collector) installationTokenScoped(ctx context.Context, baseURL, installationID, jwtToken string, scope *tokenScope) (installationCredential, error) {
	if installationID == "" {
		return installationCredential{}, fmt.Errorf("installationToken: installation_id is required")
	}
	url := baseURL + "/app/installations/" + installationID + "/access_tokens"
	var body io.Reader
	if scope != nil {
		b, err := json.Marshal(scope)
		if err != nil {
			return installationCredential{}, fmt.Errorf("installationToken: encode scope: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return installationCredential{}, fmt.Errorf("installationToken: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	if scope != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	var cred installationCredential
	if err := c.doJSON(req, http.StatusCreated, &cred); err != nil {
		return installationCredential{}, fmt.Errorf("installationToken: %w", err)
	}
	if cred.Token == "" {
		return installationCredential{}, fmt.Errorf("installationToken: empty token in response")
	}
	return cred, nil
}

// listRepos returns the installation's repos. The bool is true when the listing
// paged out early — either after retries (partial inventory) or because it hit
// maxPages with a still-full last page, so pages beyond the ceiling may exist
// and were never read. Either way the caller must mark the Result partial so
// absent repos are not mistaken for deleted, and must NOT claim this
// enumeration complete: a nil error here is not a completeness guarantee by
// itself, only "no page we read failed."
func (c *Collector) listRepos(ctx context.Context, baseURL, token string) ([]repo, bool, error) {
	var all []repo
	expected := -1
	seen := map[string]bool{}
	for page := 1; page <= maxPages; page++ {
		url := fmt.Sprintf("%s/installation/repositories?per_page=%d&page=%d", baseURL, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, false, fmt.Errorf("listRepos: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")

		var body struct {
			Repositories *[]repo `json:"repositories"`
			TotalCount   *int    `json:"total_count"`
		}
		if err := c.doJSON(req, http.StatusOK, &body); err != nil {
			// A mid-pagination failure (after retries) returns the repos we
			// have instead of aborting the connector — one flaky late-page 502
			// must not throw away all the repos of a sync. Signalled partial so
			// the sync worker skips deletion reconciliation for the missing pages.
			if page > 1 {
				log.FromContext(ctx).Warn().Err(err).Int("page", page).Int("repos_collected", len(all)).
					Msg("listRepos: page failed after retries — continuing with partial repo list")
				return all, true, nil
			}
			return nil, false, fmt.Errorf("listRepos: page %d: %w", page, err)
		}
		if body.Repositories == nil {
			return nil, false, fmt.Errorf("listRepos: page %d omitted repositories", page)
		}
		if body.TotalCount != nil {
			if *body.TotalCount < 0 || (expected >= 0 && expected != *body.TotalCount) {
				return all, true, nil
			}
			expected = *body.TotalCount
		}
		for _, r := range *body.Repositories {
			owner, name, ok := strings.Cut(r.FullName, "/")
			if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
				return nil, false, fmt.Errorf("listRepos: page %d returned a repository without a valid full name", page)
			}
			if seen[r.FullName] {
				log.FromContext(ctx).Warn().Int("page", page).Msg("repository listing repeated an identity; treating the enumeration as partial")
				return all, true, nil
			}
			seen[r.FullName] = true
			all = append(all, r)
		}
		if len(*body.Repositories) < perPage {
			return all, expected >= 0 && expected != len(all), nil // a mismatched total is incomplete
		}
		if page == maxPages {
			// The ceiling was reached with a still-full last page: there is no
			// way to tell whether the installation has exactly maxPages*perPage
			// repos or many more beyond the ceiling. Either way this walk did
			// not read every page, so it is truncated, not complete.
			log.FromContext(ctx).Warn().Int("repos_collected", len(all)).Int("max_pages", maxPages).
				Msg("listRepos: hit maxPages ceiling with a full last page — repo list truncated")
			return all, true, nil
		}
	}
	return all, false, nil
}

// apiError carries the status of a failed GitHub call so callers can
// distinguish 404 not-enabled / 403 unlicensed / 403 rate-limited. GitHub
// signals primary-limit exhaustion as 403 with X-RateLimit-Remaining: 0 —
// that is starvation, not a licensing state, and must never be classified
// as "GHAS not enabled". A secondary limit that outlasts doJSON's retries is
// reported the same way.
type apiError struct {
	status      int
	rateLimited bool
	// message is the "message" GitHub sent with the error: what tells a 403 for
	// a permission the App was never granted from one for a feature the
	// repository lacks.
	message string
}

// errorMessage returns the "message" of a GitHub error body, or the trimmed
// body itself when it is not JSON.
func errorMessage(body string) string {
	var parsed struct {
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(body), &parsed) == nil && parsed.Message != "" {
		return parsed.Message
	}
	return strings.TrimSpace(body)
}

func (e *apiError) Error() string {
	if e.rateLimited {
		return fmt.Sprintf("unexpected status %d (rate limited)", e.status)
	}
	return fmt.Sprintf("unexpected status %d", e.status)
}

// doJSON sends req, requires wantStatus, and decodes the body into out.
// It tracks X-RateLimit-* headers to throttle proactively and retries
// secondary rate limits (429, or 403 with Retry-After) and transient 5xx
// responses, each a bounded number of times.
func (c *Collector) doJSON(req *http.Request, wantStatus int, out any) error {
	return c.doJSONLimit(req, wantStatus, out, 0)
}

// doJSONLimit is doJSON that refuses a body larger than maxBody bytes (0 is no
// bound). The bound is for queries whose answer has a known ceiling; the REST
// reads that doJSON serves (an SBOM runs to tens of megabytes) have none.
func (c *Collector) doJSONLimit(req *http.Request, wantStatus int, out any, maxBody int64) error {
	// Derive the rate-limit bucket from the installation token so concurrent
	// syncs for different connectors track independently.
	token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	ctx := req.Context()
	rs := getRateStateFor(token, resourceOf(req))
	budgetKey := sharedBudgetKey(ctx, req)

	// A GET whose last body is kept goes out conditionally (conditional.go).
	var cached []byte
	key := ""
	etags := c.etags.forScope(etagScopeOf(ctx))
	if req.Method == http.MethodGet && wantStatus == http.StatusOK && etags != nil && etagCacheable(req) {
		key = etagKey(req)
		if etag, body, ok := etags.get(key); ok {
			req.Header.Set("If-None-Match", etag)
			cached = body
		}
	}

	for attempt := 0; attempt < 3; attempt++ {
		// Wait proactively if we're near the rate limit ceiling, or another
		// request on this token was just told to back off.
		if err := rs.waitIfNeeded(ctx); err != nil {
			countLimited(ctx)
			return fmt.Errorf("doJSON: rate limit wait: %w", err)
		}
		// The installation's other batches share the token: draw on the
		// shared budget too (rate_budget.go).
		if err := waitSharedBudget(ctx, budgetKey); err != nil {
			return err
		}
		release, err := rs.acquire(ctx)
		if err != nil {
			return fmt.Errorf("doJSON: %w", err)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			release()
			return fmt.Errorf("doJSON: %w", err)
		}
		// Always update rate state from response headers, even on error responses.
		updateRateState(token, rs, resp)
		shareRateState(ctx, budgetKey, rs)
		countRequest(ctx, req, resp)

		if wait, limited := secondaryLimit(resp); limited {
			_ = resp.Body.Close()
			release()
			countSecondary(ctx)
			collect.PauseRateBudget(ctx, budgetKey, time.Now().Add(wait))
			// Out of attempts, or told to wait longer than this sync is
			// willing to: the caller gets a rate-limit error at once and
			// reports the work unread, rather than sleeping the job away.
			if attempt == 2 || wait > secondaryLimitMaxWait {
				return fmt.Errorf("doJSON: %w", &apiError{status: resp.StatusCode, rateLimited: true})
			}
			rs.pause(time.Now().Add(wait))
			req = retryClone(req)
			continue
		}
		// Transient upstream failure — retry twice with short backoff (otherwise
		// a single 502 fails the request, and via listRepos the whole
		// connector sync).
		if resp.StatusCode >= 500 && attempt < 2 && serverRetry(ctx) {
			_ = resp.Body.Close()
			release()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
			}
			req = retryClone(req)
			continue
		}
		err = decodeResponse(ctx, resp, wantStatus, out, maxBody, etags, key, cached)
		release()
		return err
	}
	return fmt.Errorf("doJSON: exceeded 3 attempts")
}

// decodeResponse checks resp's status and decodes its body into out. A 304 is
// answered from the kept body; a body that came with an ETag is kept for the
// next conditional request on key ("" keeps nothing).
func decodeResponse(ctx context.Context, resp *http.Response, wantStatus int, out any, maxBody int64, etags *etagCache, key string, cached []byte) error {
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && cached != nil {
		if err := json.Unmarshal(cached, out); err != nil {
			etags.forget(key)
			return fmt.Errorf("doJSON: decode kept body: %w", err)
		}
		return nil
	}
	if resp.StatusCode != wantStatus {
		etags.forget(key)
		if resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0" {
			countLimited(ctx)
		}
		return fmt.Errorf("doJSON: %w", &apiError{
			status:      resp.StatusCode,
			rateLimited: resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0",
			message:     errorMessage(peekBody(resp)),
		})
	}
	var body io.Reader = resp.Body
	if maxBody > 0 {
		body = io.LimitReader(resp.Body, maxBody+1)
	}
	if etag := resp.Header.Get("ETag"); key != "" && etag != "" {
		head, err := io.ReadAll(io.LimitReader(body, etagMaxBody+1))
		if err != nil {
			return fmt.Errorf("doJSON: read: %w", err)
		}
		if len(head) <= etagMaxBody {
			if maxBody > 0 && int64(len(head)) > maxBody {
				return fmt.Errorf("doJSON: response larger than %d bytes", maxBody)
			}
			if err := json.Unmarshal(head, out); err != nil {
				return fmt.Errorf("doJSON: decode: %w", err)
			}
			etags.put(key, etag, head)
			return nil
		}
		body = io.MultiReader(bytes.NewReader(head), body)
	}
	cr := &countingReader{r: body}
	if err := json.NewDecoder(cr).Decode(out); err != nil {
		return fmt.Errorf("doJSON: decode: %w", err)
	}
	if maxBody > 0 && cr.n > maxBody {
		return fmt.Errorf("doJSON: response larger than %d bytes", maxBody)
	}
	return nil
}

// retryClone prepares a request for another attempt. Cloning alone is not
// enough for a POST: Do consumed the body, and the clone carries the same
// drained reader, so a retried GraphQL query would go out with an empty body
// and 400. GetBody rewinds it.
func retryClone(req *http.Request) *http.Request {
	clone := req.Clone(req.Context())
	if req.GetBody != nil {
		if body, err := req.GetBody(); err == nil {
			clone.Body = body
		}
	}
	return clone
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
