package github

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/internal/scanner/iac/sandbox"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	iacConcurrency  = 8   // max parallel repos scanned (matches GHAS/SBOM)
	iacMaxFiles     = 300 // per-repo ceiling on .tf files fetched — bounds a huge monorepo
	iacMaxFileBytes = 1 << 20
)

// collectIaC scans each non-archived repo's Terraform for misconfigurations and
// returns findings keyed to the repo (shift-left signal). Best-effort per repo:
// a repo with no .tf, no read permission, or a fetch error is silently skipped —
// only the scan of that repo degrades, never the whole sync.
//
// Findings are attached to the github_repo asset, not the deployed cloud
// resource: reliably linking a .tf resource to its live asset needs tfstate or
// a tagging convention (a source_code_defines edge), which doesn't exist yet —
// there's no general join key between a Terraform resource name and its live
// asset.
//
// fetchTerraformFiles also skips files under conventional test/example/fixture
// paths (isTestFixturePath): without it, deliberately vulnerable scanner-test
// fixtures are indistinguishable in severity from real misconfigurations.
func (c *Collector) collectIaC(ctx context.Context, baseURL, token string, repos []repo) ([]finding.Finding, map[string]iacPosture) {
	sem := make(chan struct{}, iacConcurrency)
	var mu sync.Mutex
	var all []finding.Finding
	posture := map[string]iacPosture{}
	var wg sync.WaitGroup

	for _, r := range repos {
		if r.Archived || r.DefaultBranch == "" {
			continue
		}
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					repositoryCache(ctx).markIncomplete()
					repositoryCache(ctx).degrade(coverageUnknown, kindTFResource)
					log.FromContext(ctx).Error().Interface("panic", rec).Str("repo", r.FullName).Msg("iac scan panicked; skipped")
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()

			files, _ := c.fetchTerraformFiles(ctx, baseURL, token, r)
			if len(files) == 0 {
				return
			}
			scan, gaps, failed := scanTerraform(ctx, r, files)
			issues, parseErrs := scan.Issues, scan.ParseErrors
			mu.Lock()
			p := newIaCPosture(r, "terraform", scan.Evaluated, scan.Unknown, scan.Undecided)
			if failed {
				p.Counts["terraform"] = iacCounts{Failed: true}
			}
			posture[r.FullName] = p
			mu.Unlock()
			if scan.Truncated {
				repositoryCache(ctx).degrade(coveragePartial, kindIaCTFEval)
				log.FromContext(ctx).Warn().Str("repo", r.FullName).Msg("iac: terraform evaluation stopped early — the scan is partial")
			}
			if len(parseErrs) > 0 {
				// A file that does not parse was not scanned: what it declares is
				// unknown, so its findings must not read as fixed.
				repositoryCache(ctx).degrade(coveragePartial, kindTFResource)
			}
			for name, perr := range parseErrs {
				log.FromContext(ctx).Debug().Err(perr).Str("repo", r.FullName).Str("file", name).Msg("iac: terraform parse failed")
			}
			now := time.Now()
			fs := make([]finding.Finding, 0, len(issues)+1)
			for _, is := range issues {
				fs = append(fs, iacFinding(r, "terraform", is, now))
			}
			if len(gaps) > 0 {
				fs = append(fs, iacFinding(r, "terraform", scanIncompleteIssue(gaps), now))
			}
			mu.Lock()
			all = append(all, fs...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return all, posture
}

// scanTerraform runs one repository's Terraform scan: the byte-level caps in
// this process, then the parse and evaluation in a sandboxed child. It returns
// the scan, why it is incomplete (sorted), and whether a child failed. A file
// left out before parsing leaves the files' coverage partial.
//
// When the whole scan fails, each module directory (Terraform's unit of
// evaluation) is scanned on its own to find the ones that fail, and the rest
// are scanned again together, so one bad file leaves out only its own module.
// The retry reads every variable as unknown: a module scanned without the one
// that calls it does not get the caller's inputs, and its defaults are not
// them. That result is partial (Truncated), so nothing closes on it. At most
// maxDirRetries directories are retried, within retryWindow; past either,
// the whole scan stays truncated, and no retry runs once ctx is done.
//
// A failed child marks the sync incomplete, so the result is not cached under
// the tree SHA: the failure may be the worker's (memory, a deadline), and the
// next sync should scan again.
func scanTerraform(ctx context.Context, r repo, files map[string]string) (iac.Result, []string, bool) {
	kept, left := iac.Preflight(files)
	var gaps []string
	for name, why := range left {
		gaps = append(gaps, name+": "+why)
	}
	if len(left) > 0 {
		repositoryCache(ctx).degrade(coveragePartial, kindTFResource)
	}
	limits := sandbox.CurrentLimits()
	scan, err := sandboxScan(ctx, kept, limits, iac.ScanOptions{})
	if err == nil {
		sort.Strings(gaps)
		return scan, gaps, false
	}
	repositoryCache(ctx).markIncomplete()
	var failed map[string]string
	if ctx.Err() == nil {
		log.FromContext(ctx).Warn().Err(err).Str("repo", r.FullName).Msg("iac: sandboxed terraform scan failed — retrying per module directory")
		retry := func(ctx context.Context, files map[string]string) (iac.Result, error) {
			return sandboxScan(ctx, files, limits, iac.ScanOptions{VariablesUnknown: true})
		}
		scan, failed = retryByDirectory(ctx, kept, retry)
	} else {
		scan = iac.Result{}
	}
	if len(failed) == 0 {
		gaps = append(gaps, "the scan "+failureReason(err))
	}
	for dir, reason := range failed {
		gaps = append(gaps, dirLabel(dir)+": the scan "+reason)
	}
	sort.Strings(gaps)
	scan.Truncated = true
	return scan, gaps, true
}

// sandboxScan is the sandboxed scan; tests replace it to fail chosen
// directories.
var sandboxScan = sandbox.Scan

// dirLabel names a module directory in a gap.
func dirLabel(dir string) string {
	if dir == "." {
		return "the repository root"
	}
	return dir + "/"
}

// Retry bounds: directories retried one by one, and the time they may take.
const (
	maxDirRetries = 8
	retryWindow   = 3 * time.Minute
)

// retryByDirectory scans each module directory on its own, then the ones
// that succeeded together. failed names each directory left out and why; it
// is empty, and the result too, when the retry could not narrow anything
// down (one directory, too many, or every one failing).
func retryByDirectory(ctx context.Context, files map[string]string, scan func(context.Context, map[string]string) (iac.Result, error)) (iac.Result, map[string]string) {
	dirs := map[string]map[string]string{}
	for name, content := range files {
		d := path.Dir(name)
		if dirs[d] == nil {
			dirs[d] = map[string]string{}
		}
		dirs[d][name] = content
	}
	if len(dirs) < 2 || len(dirs) > maxDirRetries {
		return iac.Result{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, retryWindow)
	defer cancel()
	failed := map[string]string{}
	good := map[string]string{}
	for d, set := range dirs {
		if _, err := scan(ctx, set); err != nil {
			failed[d] = failureReason(err)
			continue
		}
		for name, content := range set {
			good[name] = content
		}
	}
	if len(good) == 0 || len(failed) == 0 {
		return iac.Result{}, nil
	}
	res, err := scan(ctx, good)
	if err != nil {
		return iac.Result{}, nil
	}
	return res, failed
}

func failureReason(err error) string {
	var f *sandbox.Failure
	if errors.As(err, &f) {
		return f.Reason
	}
	return err.Error()
}

// scanIncompleteIssue is the coverage finding naming why a repository's
// Terraform was not scanned in full.
func scanIncompleteIssue(gaps []string) iac.Issue {
	return iac.Issue{
		RuleID:   iac.RuleScanIncomplete,
		Title:    "Terraform scan incomplete",
		Severity: string(finding.SeverityInfo),
		Resource: "terraform",
		Detail: "Part of this repository's Terraform was not scanned, so its IaC findings are not closed until it is:\n- " +
			strings.Join(gaps, "\n- "),
		Fix: "Split or simplify the configuration named above (Vulngraph scans at most 4 MiB of Terraform per repository, nested at most 256 levels).",
	}
}

// iacPosture is what one repository's IaC scan could evaluate, per source:
// the (declared resource, live check) pairs a check settled, and those it
// could not because the configuration does not fix a value it reads. A
// source whose sandboxed scan failed is marked failed: its counts do not
// measure it, and are not published.
//
// Undecided holds the finding IDs of the unknown pairs: the lifecycle must
// neither raise nor close those.
type iacPosture struct {
	Counts    map[string]iacCounts
	Undecided []string
}

// iacCounts is one source's evaluation counts.
type iacCounts struct {
	Evaluated, Unknown int
	Failed             bool
}

func newIaCPosture(r repo, source string, evaluated, unknown int, undecided []iac.IssueKey) iacPosture {
	p := iacPosture{Counts: map[string]iacCounts{source: {Evaluated: evaluated, Unknown: unknown}}}
	for _, k := range undecided {
		p.Undecided = append(p.Undecided, iacFindingID(r, k.Resource, k.RuleID))
	}
	return p
}

func (p iacPosture) add(o iacPosture) iacPosture {
	out := iacPosture{Counts: map[string]iacCounts{}, Undecided: append(p.Undecided, o.Undecided...)}
	for _, m := range []map[string]iacCounts{p.Counts, o.Counts} {
		for source, c := range m {
			sum := out.Counts[source]
			out.Counts[source] = iacCounts{Evaluated: sum.Evaluated + c.Evaluated, Unknown: sum.Unknown + c.Unknown, Failed: sum.Failed || c.Failed}
		}
	}
	return out
}

// iacPostureMetadata is the github_repo metadata for a repository's scan:
// each source's counts ("iac_<source>_checks_evaluated" and _unknown), and
// their totals ("iac_checks_evaluated" and _unknown). A repository whose IaC
// was never read gets none, a source whose scan failed gets none, and the
// totals are left out when any source failed: unmeasured, not zero.
func iacPostureMetadata(coverage map[string]string, p iacPosture) map[string]string {
	read := false
	for _, kind := range iacCoverageKinds {
		read = read || coverage[kind] == coverageComplete || coverage[kind] == coveragePartial
	}
	if !read {
		return nil
	}
	out := map[string]string{}
	var evaluated, unknown int
	failed := false
	for source, c := range p.Counts {
		if c.Failed {
			failed = true
			continue
		}
		out["iac_"+source+"_checks_evaluated"] = strconv.Itoa(c.Evaluated)
		out["iac_"+source+"_checks_unknown"] = strconv.Itoa(c.Unknown)
		evaluated, unknown = evaluated+c.Evaluated, unknown+c.Unknown
	}
	if !failed {
		out["iac_checks_evaluated"] = strconv.Itoa(evaluated)
		out["iac_checks_unknown"] = strconv.Itoa(unknown)
	}
	return out
}

func iacFindingID(r repo, resource, rule string) string {
	return fmt.Sprintf("iac:%s:%s:%s", r.FullName, resource, rule)
}

// iacFinding maps one scan issue onto a finding on the repository. The ID
// carries the resource key and the rule ID — a live check ID for a registry
// check — under the "iac:" prefix, so it can never collide with the live
// finding the same check raises on the deployed resource.
func iacFinding(r repo, source string, is iac.Issue, now time.Time) finding.Finding {
	md := map[string]string{"iac_resource": is.Resource, "iac_file": is.File, collect.IaCSourceKey: source}
	location := is.File
	if is.Line > 0 {
		md["iac_line"] = strconv.Itoa(is.Line)
		location = fmt.Sprintf("%s:%d", is.File, is.Line)
	}
	if is.AssetType != "" {
		md["iac_asset_type"] = is.AssetType
	}
	return finding.Finding{
		ID:           iacFindingID(r, is.Resource, is.RuleID),
		Source:       "iac",
		Type:         "misconfiguration",
		Severity:     iacSeverity(is.Severity),
		Title:        is.Title,
		Description:  fmt.Sprintf("%s\n\nResource: %s (%s)", is.Detail, is.Resource, location),
		ResourceType: "github_repo",
		ResourceID:   r.FullName,
		ResourceName: r.Name,
		Region:       "global",
		CheckID:      is.RuleID,
		Remediation:  is.Fix,
		DetectedAt:   now,
		Metadata:     md,
	}
}

// treeResponse is a recursive git tree listing. An entry's SHA is its blob's
// object ID and Size its byte size (blobs only), which is what lets the files
// be read by ID in batches (source_prefetch.go).
type treeResponse struct {
	SHA       string      `json:"sha"`
	Tree      []treeEntry `json:"tree"`
	Truncated bool        `json:"truncated"`
}

// treeEntry is one node in a git tree listing.
type treeEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

// repoTree lists a repo's default-branch tree recursively. Shared because every
// per-repo file ingest here needs it; callers decide what to do about tree.Truncated, which is why it is
// returned rather than logged in here.
func (c *Collector) repoTree(ctx context.Context, baseURL, token string, r repo) (treeResponse, bool) {
	cache := repositoryCache(ctx)
	tree, ok := c.readRepoTree(ctx, baseURL, token, r)
	if !ok || tree.Tree == nil || tree.Truncated {
		cache.markIncomplete()
	}
	if ok {
		cache.observeTree(tree.SHA)
	}
	return tree, ok
}

func (c *Collector) readRepoTree(ctx context.Context, baseURL, token string, r repo) (treeResponse, bool) {
	url := fmt.Sprintf("%s/repos/%s/git/trees/%s?recursive=1", baseURL, r.FullName, escapePath(r.DefaultBranch))
	if ctx.Err() != nil {
		return treeResponse{}, false
	}
	cache, key := repositoryCache(ctx), repositoryReadKey{URL: url, Token: token}
	if tree, ok := cache.tree(key); ok {
		return tree, true
	}
	if cache.empty(key) {
		return treeResponse{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return treeResponse{}, false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")

	var tree treeResponse
	if err := c.doJSON(req, http.StatusOK, &tree); err != nil {
		// 409 is an empty repository: every reader would ask again and be
		// told the same, so the answer is kept for this repository's read.
		var ae *apiError
		if errors.As(err, &ae) && ae.status == http.StatusConflict {
			cache.rememberEmpty(key)
		}
		if !isGHASSkippable(err) {
			log.FromContext(ctx).Debug().Err(err).Str("repo", r.FullName).Msg("github: tree fetch failed")
		}
		return treeResponse{}, false
	}
	if ctx.Err() != nil {
		return treeResponse{}, false
	}
	cache.rememberTree(key, tree)
	return tree, true
}

// fetchTerraformFiles lists the repo's default-branch tree and fetches the
// content of every Terraform file — *.tf and the variable files Terraform
// loads on its own (iac.IsTerraformFile) — capped. Returns filename → content.
func (c *Collector) fetchTerraformFiles(ctx context.Context, baseURL, token string, r repo) (map[string]string, bool) {
	tree, ok := c.repoTree(ctx, baseURL, token, r)
	if !ok || tree.Tree == nil {
		repositoryCache(ctx).degrade(coverageUnknown, kindTFResource)
		return nil, true
	}
	if tree.Truncated {
		repositoryCache(ctx).degrade(coveragePartial, kindTFResource)
		log.FromContext(ctx).Warn().Str("repo", r.FullName).Msg("iac: repo tree truncated by GitHub — some .tf files not scanned")
	}

	incomplete := tree.Truncated
	files := map[string]string{}
	for _, e := range tree.Tree {
		if e.Type != "blob" || (!iac.IsTerraformFile(e.Path) && !iac.IsCloudFormationCandidate(e.Path)) {
			continue
		}
		if isTestFixturePath(e.Path) {
			continue
		}
		if len(files) >= iacMaxFiles {
			incomplete = true
			// The cap stops every read of the same tree at the same file, so
			// the partial read is still that tree's derivation.
			repositoryCache(ctx).degrade(coveragePartial, kindTFResource)
			log.FromContext(ctx).Warn().Str("repo", r.FullName).Int("cap", iacMaxFiles).Msg("iac: .tf file cap hit — remaining files not scanned")
			break
		}
		content, ok := c.fetchFileContent(ctx, baseURL, token, r, e.Path)
		if !ok {
			incomplete = true
			repositoryCache(ctx).degrade(coveragePartial, kindTFResource)
			continue
		}
		files[e.Path] = content
	}
	return files, incomplete
}

// testFixturePathSegments are path components that mark a Terraform file as
// scanner/example fixture content rather than deployment config actually meant
// to be applied — e.g. a scanner-test repo's test/test_project/main.tf that
// defines aws_s3_bucket.vulnerable_bucket and aws_security_group.vulnerable_sg
// on purpose, to exercise a scanner. Matched as whole path
// segments (split on "/"), never substring, so a legitimately-named directory
// like "latest/" or "contest-entries/" is never caught.
var testFixturePathSegments = map[string]struct{}{
	"test":       {},
	"tests":      {},
	"testdata":   {},
	"example":    {},
	"examples":   {},
	"fixture":    {},
	"fixtures":   {},
	".terraform": {}, // downloaded module cache, never authored source
}

// isTestFixturePath reports whether path (repo-relative, forward-slash
// separated) has any directory component identifying it as scanner-fixture or
// example content rather than real deployment Terraform. Conservative and
// path-segment-exact by design: a false negative (missing a fixture path) just
// means one extra low-value finding; a false positive (skipping a real
// production file) hides a real misconfiguration, which is the worse failure
// mode.
func isTestFixturePath(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if _, ok := testFixturePathSegments[strings.ToLower(seg)]; ok {
			return true
		}
	}
	return false
}

type contentResponse struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
	Size     int    `json:"size"`
}

// fetchFileContent reads one file. A file GitHub will not inline, or one over
// the size cap, is skipped the same way on every read of the same tree; any
// other failure marks the repository's read incomplete.
func (c *Collector) fetchFileContent(ctx context.Context, baseURL, token string, r repo, path string) (string, bool) {
	content, skipped, ok := c.readFileContent(ctx, baseURL, token, r, path)
	if !ok && !skipped {
		repositoryCache(ctx).markIncomplete()
	}
	return content, ok
}

// contentsURL is the REST URL of one file on r's default branch, which also
// keys the file in the repository's read cache.
func contentsURL(baseURL string, r repo, path string) string {
	return fmt.Sprintf("%s/repos/%s/contents/%s?ref=%s", baseURL, r.FullName, escapePath(path), neturl.QueryEscape(r.DefaultBranch))
}

func (c *Collector) readFileContent(ctx context.Context, baseURL, token string, r repo, path string) (content string, skipped, ok bool) {
	url := contentsURL(baseURL, r, path)
	if ctx.Err() != nil {
		return "", false, false
	}
	cache, key := repositoryCache(ctx), repositoryReadKey{URL: url, Token: token}
	if content, ok := cache.file(key); ok {
		return content, false, true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false, false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")

	var cr contentResponse
	if err := c.doJSON(req, http.StatusOK, &cr); err != nil {
		return "", false, false
	}
	if cr.Size > iacMaxFileBytes || cr.Encoding != "base64" {
		return "", true, false
	}
	// GitHub base64 content is newline-wrapped.
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(cr.Content, "\n", ""))
	if err != nil || ctx.Err() != nil {
		return "", false, false
	}
	if len(decoded) > iacMaxFileBytes {
		return "", true, false
	}
	content = string(decoded)
	cache.rememberFile(key, content)
	return content, false, true
}

// escapePath escapes a repository path or ref for a URL path, one segment at
// a time so the separators stay. Unescaped, a "#" or "?" in a file name ends
// the path there and the request reads some other file, or none.
func escapePath(p string) string {
	segments := strings.Split(p, "/")
	for i, segment := range segments {
		segments[i] = neturl.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

func iacSeverity(s string) finding.Severity {
	switch s {
	case iac.SeverityCritical:
		return finding.SeverityCritical
	case iac.SeverityHigh:
		return finding.SeverityHigh
	case iac.SeverityMedium:
		return finding.SeverityMedium
	case string(finding.SeverityInfo):
		return finding.SeverityInfo
	default:
		return finding.SeverityLow
	}
}
