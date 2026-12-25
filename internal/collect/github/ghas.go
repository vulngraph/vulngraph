package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const ghasConcurrency = 8 // max parallel GHAS API calls (same as SBOM)

// errOrgAlertsUnsupported marks an org-level alert endpoint the installation
// cannot read: a 404 (older GHES doesn't serve it) or a non-rate-limited 403
// (the App holds repo-scoped secret_scanning_alerts:read but was never granted
// the org-level scope). Both mean "ask each repo instead", NOT "this org has
// no GHAS" — misclassifying either as unlicensed would write off every repo
// in the org from one call. A RATE-LIMITED 403 is deliberately excluded:
// falling back there would fan thousands of repo calls into an already-empty
// budget.
var errOrgAlertsUnsupported = errors.New("github: org-level alert endpoint not available")

// orgEndpointUnavailable reports whether a page-1 error means the org-level
// endpoint is unreadable for this token and the per-repo fallback should run.
func orgEndpointUnavailable(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) || ae.rateLimited {
		return false
	}
	return ae.status == http.StatusNotFound || ae.status == http.StatusForbidden
}

// ghasSkip classifies why a repo (or a whole org's repos) yielded no alerts.
type ghasSkip int

const (
	skipNone       ghasSkip = iota
	skipRateLimit           // budget exhausted, or the reset lies past the job deadline
	skipNotEnabled          // 404, or a 403 saying the feature is off for the repo
	skipUnlicensed          // a 403 saying Advanced Security is not licensed
	skipPermission          // a 403 for a permission the App was never granted
	skipOther               // unexpected error, including a 403 nothing explains
)

// ghasKind is one alert family and the App permission its read needs.
type ghasKind struct {
	name       string
	permission string
}

var (
	kindCodeScanning   = ghasKind{name: "code scanning", permission: "Code scanning alerts: read"}
	kindSecretScanning = ghasKind{name: "secret scanning", permission: "Secret scanning alerts: read"}
)

// classifyGHASErr buckets an alert-fetch error. A 403 is three different
// answers: budget exhaustion (X-RateLimit-Remaining 0), a repository that has
// the feature off or unlicensed, and an App that was never granted the
// permission. Only the first two say the repository has no alerts; the third
// says nothing about its alerts and must stay visible as unknown. The answer is
// read from GitHub's message alone: X-Accepted-GitHub-Permissions rides on
// nearly every response, so a 403 that merely carries it explains nothing and
// is a failed read, as is any message this does not recognise ("Repository
// access has been disabled").
func classifyGHASErr(err error) ghasSkip {
	if err == nil {
		return skipNone
	}
	if errors.Is(err, errRateLimitWait) || errors.Is(err, context.DeadlineExceeded) {
		return skipRateLimit
	}
	var ae *apiError
	if !errors.As(err, &ae) {
		return skipOther
	}
	switch {
	case ae.rateLimited:
		return skipRateLimit
	case ae.status == http.StatusNotFound:
		return skipNotEnabled
	case ae.status != http.StatusForbidden:
		return skipOther
	}
	msg := strings.ToLower(ae.message)
	switch {
	case strings.Contains(msg, "not accessible by"):
		return skipPermission
	case strings.Contains(msg, "advanced security"):
		return skipUnlicensed
	case strings.Contains(msg, "scanning is disabled") || strings.Contains(msg, "scanning is not enabled") ||
		strings.Contains(msg, "code security must be enabled"):
		return skipNotEnabled
	}
	return skipOther
}

// isGHASSkippable reports whether an API error is an expected answer for a
// repository or token that cannot serve this read, as opposed to starvation or
// a failure. A rate-limited 403 is deliberately NOT skippable.
func isGHASSkippable(err error) bool {
	switch classifyGHASErr(err) {
	case skipNotEnabled, skipUnlicensed, skipPermission:
		return true
	}
	return false
}

// ghasStats counts the repo reads skipped during a sweep, by reason, so one
// summary line can replace per-repo debug spam and the connector can say what
// it could not read.
type ghasStats struct {
	mu          sync.Mutex
	rateLimited int
	notEnabled  int
	unlicensed  int
	failed      int
	// denied counts repos by the alert family whose permission the App lacks.
	denied map[ghasKind]int
}

func (s *ghasStats) add(skip ghasSkip, kind ghasKind, repos int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch skip {
	case skipRateLimit:
		s.rateLimited += repos
	case skipNotEnabled:
		s.notEnabled += repos
	case skipUnlicensed:
		s.unlicensed += repos
	case skipPermission:
		if s.denied == nil {
			s.denied = map[ghasKind]int{}
		}
		s.denied[kind] += repos
	case skipOther:
		s.failed += repos
	}
}

// causes says why the alert listing is incomplete, one line per cause. A
// repository without the feature is a finished answer and adds nothing; a
// permission gap, starvation or a failed read leaves alerts unknown.
//
// Each is marked: a rate-limited read is a budget the next sweep has again; a
// permission gap or a failed read is not.
func (s *ghasStats) causes() partialCauses {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out partialCauses
	for _, kind := range []ghasKind{kindCodeScanning, kindSecretScanning} {
		if n := s.denied[kind]; n > 0 {
			out.gap(fmt.Sprintf("GitHub App lacks %s: %s alerts are unknown on %d repositories", kind.permission, kind.name, n))
		}
	}
	if s.rateLimited > 0 {
		out.budget(fmt.Sprintf("GitHub alert reads were rate limited on %d repository reads", s.rateLimited))
	}
	if s.failed > 0 {
		out.gap(fmt.Sprintf("GitHub alert reads failed on %d repository reads", s.failed))
	}
	return out
}

func (s *ghasStats) deniedTotal() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, n := range s.denied {
		total += n
	}
	return total
}

// collectGHAS fetches open code-scanning and secret-scanning alerts for the
// installation as findings, and the alerts GitHub recently closed as closures
// (ghas_closed.go). It prefers the org-level list endpoints — open and recently
// closed, per kind, so 4 paginated calls per org instead of 4 per repo, a few
// dozen calls where the per-repo walk cost thousands against a 5,000/hr
// budget — and falls back to per-repo listing where
// an org endpoint is unreadable for this token (see errOrgAlertsUnsupported).
// Best-effort throughout: skipped repos are counted and summarised in a single
// warn line, and the returned reasons are non-empty exactly when some alerts
// are unknown (a missing App permission, starvation or a failed read).
func (c *Collector) collectGHAS(ctx context.Context, baseURL, token string, repos []repo) ([]finding.Finding, []collect.FindingClosure, []string) {
	fs, closed, causes, _ := c.collectGHASCovered(ctx, baseURL, token, repos)
	return fs, closed, causes.reasons
}

// collectGHASCovered is collectGHAS with each repository's alert-read coverage,
// and its reasons marked by whether a rate limit alone explains them.
func (c *Collector) collectGHASCovered(ctx context.Context, baseURL, token string, repos []repo) ([]finding.Finding, []collect.FindingClosure, partialCauses, *alertCoverage) {
	logger := log.FromContext(ctx)
	cov := newAlertCoverage()
	// Two repo sets, because archival means different things to the two alert
	// kinds. Archiving freezes commits, so a code-scanning alert on an archived
	// repo describes code that can no longer ship — but it does NOT revoke a
	// leaked credential, which stays valid until someone rotates it. Filtering
	// archived repos out of both sets would drop open secret alerts for
	// credentials that are still valid.
	scannable := make(map[string]repo, len(repos))  // non-archived: code scanning
	secretable := make(map[string]repo, len(repos)) // all repos: secret scanning
	orgRepos := make(map[string][]repo)
	var orgs []string
	for _, r := range repos {
		secretable[r.FullName] = r
		if !r.Archived {
			scannable[r.FullName] = r
		}
		org, _, _ := strings.Cut(r.FullName, "/")
		if _, seen := orgRepos[org]; !seen {
			orgs = append(orgs, org)
		}
		orgRepos[org] = append(orgRepos[org], r)
	}

	var st ghasStats
	var all []finding.Finding
	var closed []collect.FindingClosure
	cutoff := time.Now().Add(-closedAlertLookback)
	for _, org := range orgs {
		cs, csErr := c.orgCodeScanningFindings(ctx, baseURL, token, org, scannable)
		ss, ssErr := c.orgSecretScanningFindings(ctx, baseURL, token, org, secretable)
		all = append(all, cs...)
		all = append(all, ss...)
		// Closed alerts are read only where the open listing answered: an org
		// endpoint that just failed or rate-limited would fail the same way.
		closed = append(closed, c.orgClosedGHAS(ctx, baseURL, token, org, csErr == nil, ssErr == nil, scannable, secretable, cutoff)...)

		for _, read := range []struct {
			kind ghasKind
			err  error
		}{{kindCodeScanning, csErr}, {kindSecretScanning, ssErr}} {
			if errors.Is(read.err, errOrgAlertsUnsupported) {
				continue // the per-repo fallback records each repository
			}
			skip := classifyGHASErr(read.err)
			cov.setOrg(orgRepos[org], read.kind, readFromSkip(skip, read.kind))
			if read.err == nil {
				continue
			}
			if skip == skipOther {
				logger.Warn().Err(read.err).Str("org", org).Msg("ghas: org alert fetch failed")
			}
			st.add(skip, read.kind, readableRepos(orgRepos[org], read.kind))
		}

		fallbackCS := errors.Is(csErr, errOrgAlertsUnsupported)
		fallbackSS := errors.Is(ssErr, errOrgAlertsUnsupported)
		if fallbackCS || fallbackSS {
			fs, cl := c.collectGHASPerRepo(ctx, baseURL, token, orgRepos[org], fallbackCS, fallbackSS, cutoff, &st, cov)
			all = append(all, fs...)
			closed = append(closed, cl...)
		}
	}

	causes := st.causes()
	reasons := causes.reasons
	if len(reasons) > 0 || st.notEnabled > 0 || st.unlicensed > 0 {
		logger.Warn().
			Int("reads_skipped_rate_limit", st.rateLimited).
			Int("reads_ghas_not_enabled", st.notEnabled).
			Int("reads_ghas_unlicensed", st.unlicensed).
			Int("reads_ghas_permission_denied", st.deniedTotal()).
			Int("reads_failed", st.failed).
			Strs("unknown_because", reasons).
			Msg("ghas: repo reads skipped this sweep")
	}
	return all, closed, causes, cov
}

// readableRepos counts the repos a kind's alerts are read for: every repo for
// secrets, the non-archived ones for code scanning.
func readableRepos(repos []repo, kind ghasKind) int {
	n := 0
	for _, r := range repos {
		if !r.Archived || kind != kindCodeScanning {
			n++
		}
	}
	return n
}

// collectGHASPerRepo is the fallback path for orgs whose GHES doesn't serve
// the org-level alert endpoints: fan out per repo with bounded concurrency,
// hitting only the endpoint(s) that needed the fallback. A repo's closed alerts
// are read only for a kind whose open listing answered for that repo: a repo
// without GHAS would 404 the closed listing too.
//
// A permission is granted to the installation, not to a repository, so once
// one repo answers that the App lacks a kind's permission the rest are not
// asked: each would be refused the same way, at the cost of a request apiece
// from a budget the rest of the sweep needs.
func (c *Collector) collectGHASPerRepo(ctx context.Context, baseURL, token string, repos []repo, doCS, doSS bool, cutoff time.Time, st *ghasStats, cov *alertCoverage) ([]finding.Finding, []collect.FindingClosure) {
	sem := make(chan struct{}, ghasConcurrency)
	var mu sync.Mutex
	var all []finding.Finding
	var closed []collect.FindingClosure
	var wg sync.WaitGroup
	var csDenied, ssDenied atomic.Bool

	for _, r := range repos {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A decode/nil panic in one repo's alert fetch must not crash the
			// worker pod mid-sync — degrade that repo, keep the rest.
			defer func() {
				if rec := recover(); rec != nil {
					st.add(skipOther, ghasKind{}, 1)
					cov.fail(r)
					log.FromContext(ctx).Error().Interface("panic", rec).Str("repo", r.FullName).Msg("ghas alert fetch panicked; skipped")
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()

			var fs []finding.Finding
			var cl []collect.FindingClosure
			// Archived repos are queried for secrets but not for code scanning —
			// same asymmetry as the org-level path (a leaked credential outlives
			// archival; unshippable code does not).
			if doCS && !r.Archived {
				if csDenied.Load() {
					st.add(skipPermission, kindCodeScanning, 1)
					cov.set(r.FullName, kindCodeScanning, readFromSkip(skipPermission, kindCodeScanning))
				} else {
					cs, s := c.repoCodeScanningAlerts(ctx, baseURL, token, r)
					fs = append(fs, cs...)
					if s == skipPermission {
						csDenied.Store(true)
					}
					st.add(s, kindCodeScanning, 1)
					cov.set(r.FullName, kindCodeScanning, readFromSkip(s, kindCodeScanning))
					if s == skipNone {
						cl = append(cl, c.repoClosedCodeScanning(ctx, baseURL, token, r, cutoff)...)
					}
				}
			}
			if doSS {
				if ssDenied.Load() {
					st.add(skipPermission, kindSecretScanning, 1)
					cov.set(r.FullName, kindSecretScanning, readFromSkip(skipPermission, kindSecretScanning))
				} else {
					ss, s := c.repoSecretScanningAlerts(ctx, baseURL, token, r)
					fs = append(fs, ss...)
					if s == skipPermission {
						ssDenied.Store(true)
					}
					st.add(s, kindSecretScanning, 1)
					cov.set(r.FullName, kindSecretScanning, readFromSkip(s, kindSecretScanning))
					if s == skipNone {
						cl = append(cl, c.repoClosedSecretScanning(ctx, baseURL, token, r, cutoff)...)
					}
				}
			}
			if len(fs) > 0 || len(cl) > 0 {
				mu.Lock()
				all = append(all, fs...)
				closed = append(closed, cl...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return all, closed
}

// alertRepo is the repository object embedded in org-level alerts; full_name
// keys back into the installation's repo set (which also filters archived
// repos and repos outside the installation).
type alertRepo struct {
	FullName string `json:"full_name"`
}

// ── Code scanning ─────────────────────────────────────────────────────────────

type codeScanAlert struct {
	Number    int       `json:"number"`
	CreatedAt time.Time `json:"created_at"`
	State     string    `json:"state"`
	Rule      struct {
		ID                    string `json:"id"`
		Name                  string `json:"name"`
		Description           string `json:"description"`
		Severity              string `json:"severity"`                // "note","warning","error"
		SecuritySeverityLevel string `json:"security_severity_level"` // "critical","high","medium","low"
	} `json:"rule"`
	Tool struct {
		Name string `json:"name"`
	} `json:"tool"`
	MostRecentInstance struct {
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
		Location struct {
			Path string `json:"path"`
		} `json:"location"`
	} `json:"most_recent_instance"`
}

type orgCodeScanAlert struct {
	codeScanAlert
	Repository alertRepo `json:"repository"`
}

// codeScanSource and secretSource are the finding sources GHAS alerts are
// recorded under.
const (
	codeScanSource = "ghas_code_scanning"
	secretSource   = "ghas_secrets"
)

// codeScanFindingID and secretFindingID derive a finding's ID from repo full
// name + alert number, so org-level and per-repo collection produce identical
// findings that upsert in place, and a closed alert names the finding its open
// alert was recorded under.
func codeScanFindingID(repoFullName string, number int) string {
	return fmt.Sprintf("%s:%s:%d", codeScanSource, repoFullName, number)
}

func secretFindingID(repoFullName string, number int) string {
	return fmt.Sprintf("%s:%s:%d", secretSource, repoFullName, number)
}

// codeScanFinding maps one code-scanning alert to a finding.
func codeScanFinding(r repo, a codeScanAlert, now time.Time) finding.Finding {
	return finding.Finding{
		ID:           codeScanFindingID(r.FullName, a.Number),
		Source:       codeScanSource,
		Type:         "code_vulnerability",
		Severity:     codeScanSeverity(a.Rule.SecuritySeverityLevel, a.Rule.Severity),
		Title:        codeScanTitle(a),
		Description:  a.Rule.Description + descSuffix(a.MostRecentInstance.Message.Text, a.MostRecentInstance.Location.Path),
		ResourceType: "github_repo",
		ResourceID:   r.FullName,
		ResourceName: r.Name,
		Region:       "global",
		CheckID:      a.Rule.ID,
		DetectedAt:   coalesceTime(a.CreatedAt, now),
		Metadata:     codeScanMetadata(a.MostRecentInstance.Location.Path),
	}
}

// codeScanMetadata carries the file an alert's latest instance is in
// (finding.CodeScanPathKey), so a workflow-file alert can be told from one in
// application code. Absent when the alert names no file.
func codeScanMetadata(path string) map[string]string {
	if path == "" {
		return nil
	}
	return map[string]string{finding.CodeScanPathKey: path}
}

func (c *Collector) orgCodeScanningFindings(ctx context.Context, baseURL, token, org string, active map[string]repo) ([]finding.Finding, error) {
	var out []finding.Finding
	now := time.Now()
	for page := 1; page <= maxPages; page++ {
		url := fmt.Sprintf("%s/orgs/%s/code-scanning/alerts?state=open&per_page=%d&page=%d", baseURL, org, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return out, fmt.Errorf("orgCodeScanningFindings: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")

		var batch []orgCodeScanAlert
		if err := c.doJSON(req, http.StatusOK, &batch); err != nil {
			if page == 1 && orgEndpointUnavailable(err) {
				return out, errOrgAlertsUnsupported
			}
			return out, fmt.Errorf("orgCodeScanningFindings: %s page %d: %w", org, page, err)
		}
		if batch == nil {
			return out, fmt.Errorf("orgCodeScanningFindings: null alert list")
		}
		for _, a := range batch {
			if r, ok := active[a.Repository.FullName]; ok {
				out = append(out, codeScanFinding(r, a.codeScanAlert, now))
			}
		}
		if len(batch) < perPage {
			return out, nil
		}
	}
	return out, fmt.Errorf("orgCodeScanningFindings: page limit %d reached", maxPages)
}

func (c *Collector) repoCodeScanningAlerts(ctx context.Context, baseURL, token string, r repo) ([]finding.Finding, ghasSkip) {
	var alerts []codeScanAlert
	skip := skipNone
	for page := 1; page <= maxPages; page++ {
		url := fmt.Sprintf("%s/repos/%s/code-scanning/alerts?state=open&per_page=%d&page=%d",
			baseURL, r.FullName, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			skip = skipOther
			break
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")

		var batch []codeScanAlert
		if err := c.doJSON(req, http.StatusOK, &batch); err != nil {
			skip = classifyGHASErr(err)
			if skip == skipOther {
				log.FromContext(ctx).Debug().Err(err).Str("repo", r.FullName).Msg("code-scanning: fetch failed")
			}
			break
		}
		if batch == nil {
			skip = skipOther
			break
		}
		alerts = append(alerts, batch...)
		if len(batch) < perPage {
			break
		}
		if page == maxPages {
			skip = skipOther
		}
	}

	now := time.Now()
	findings := make([]finding.Finding, 0, len(alerts))
	for _, a := range alerts {
		findings = append(findings, codeScanFinding(r, a, now))
	}
	return findings, skip
}

// ── Secret scanning ───────────────────────────────────────────────────────────

type secretAlert struct {
	Number                int       `json:"number"`
	CreatedAt             time.Time `json:"created_at"`
	State                 string    `json:"state"`
	SecretType            string    `json:"secret_type"`
	SecretTypeDisplayName string    `json:"secret_type_display_name"`
	// Validity is GitHub's check of the credential against its provider:
	// "active", "inactive" or "unknown", absent where validity checks are off
	// or the provider is not one GitHub can check.
	Validity string `json:"validity"`
}

type orgSecretAlert struct {
	secretAlert
	Repository alertRepo `json:"repository"`
}

// secretFinding maps one secret-scanning alert to a finding; same ID contract
// as codeScanFinding. GitHub's validity verdict is carried in Metadata only
// when it is one GitHub defines: anything else is recorded as absent, which
// the must-fix classifier reads as unknown.
func secretFinding(r repo, a secretAlert, now time.Time) finding.Finding {
	displayName := a.SecretTypeDisplayName
	if displayName == "" {
		displayName = a.SecretType
	}
	var meta map[string]string
	switch v := strings.ToLower(a.Validity); v {
	case finding.SecretValidityActive, finding.SecretValidityInactive, finding.SecretValidityUnknown:
		meta = map[string]string{finding.SecretValidityKey: v}
	}
	return finding.Finding{
		ID:           secretFindingID(r.FullName, a.Number),
		Source:       secretSource,
		Type:         "exposure",
		Severity:     finding.SeverityHigh,
		Title:        "Exposed secret: " + displayName,
		Description:  fmt.Sprintf("Secret of type %q detected in repository %s. Rotate immediately.", displayName, r.FullName),
		ResourceType: "github_repo",
		ResourceID:   r.FullName,
		ResourceName: r.Name,
		Region:       "global",
		CheckID:      a.SecretType,
		DetectedAt:   coalesceTime(a.CreatedAt, now),
		Metadata:     meta,
	}
}

func (c *Collector) orgSecretScanningFindings(ctx context.Context, baseURL, token, org string, active map[string]repo) ([]finding.Finding, error) {
	var out []finding.Finding
	now := time.Now()
	for page := 1; page <= maxPages; page++ {
		url := fmt.Sprintf("%s/orgs/%s/secret-scanning/alerts?state=open&hide_secret=true&per_page=%d&page=%d", baseURL, org, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return out, fmt.Errorf("orgSecretScanningFindings: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")

		var batch []orgSecretAlert
		if err := c.doJSON(req, http.StatusOK, &batch); err != nil {
			if page == 1 && orgEndpointUnavailable(err) {
				return out, errOrgAlertsUnsupported
			}
			return out, fmt.Errorf("orgSecretScanningFindings: %s page %d: %w", org, page, err)
		}
		if batch == nil {
			return out, fmt.Errorf("orgSecretScanningFindings: null alert list")
		}
		for _, a := range batch {
			if r, ok := active[a.Repository.FullName]; ok {
				out = append(out, secretFinding(r, a.secretAlert, now))
			}
		}
		if len(batch) < perPage {
			return out, nil
		}
	}
	return out, fmt.Errorf("orgSecretScanningFindings: page limit %d reached", maxPages)
}

func (c *Collector) repoSecretScanningAlerts(ctx context.Context, baseURL, token string, r repo) ([]finding.Finding, ghasSkip) {
	var alerts []secretAlert
	skip := skipNone
	for page := 1; page <= maxPages; page++ {
		url := fmt.Sprintf("%s/repos/%s/secret-scanning/alerts?state=open&hide_secret=true&per_page=%d&page=%d",
			baseURL, r.FullName, perPage, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			skip = skipOther
			break
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")

		var batch []secretAlert
		if err := c.doJSON(req, http.StatusOK, &batch); err != nil {
			skip = classifyGHASErr(err)
			if skip == skipOther {
				log.FromContext(ctx).Debug().Err(err).Str("repo", r.FullName).Msg("secret-scanning: fetch failed")
			}
			break
		}
		if batch == nil {
			skip = skipOther
			break
		}
		alerts = append(alerts, batch...)
		if len(batch) < perPage {
			break
		}
		if page == maxPages {
			skip = skipOther
		}
	}

	now := time.Now()
	findings := make([]finding.Finding, 0, len(alerts))
	for _, a := range alerts {
		findings = append(findings, secretFinding(r, a, now))
	}
	return findings, skip
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// codeScanSeverity maps GitHub's security_severity_level (preferred) or
// rule severity to a finding.Severity. Falls back to Medium when unknown.
func codeScanSeverity(secLevel, ruleSev string) finding.Severity {
	switch strings.ToLower(secLevel) {
	case "critical":
		return finding.SeverityCritical
	case "high":
		return finding.SeverityHigh
	case "medium":
		return finding.SeverityMedium
	case "low":
		return finding.SeverityLow
	}
	// Fall back to rule severity ("error"/"warning"/"note")
	switch strings.ToLower(ruleSev) {
	case "error":
		return finding.SeverityHigh
	case "warning":
		return finding.SeverityMedium
	case "note":
		return finding.SeverityLow
	}
	return finding.SeverityMedium
}

// packageRuleNames are the rule names Trivy's SARIF gives every package
// vulnerability: a category, not a title. The rule id is the CVE, and the
// alert's message names the package ("Package: openssl").
var packageRuleNames = map[string]bool{
	"OsPackageVulnerability":               true,
	"LanguageSpecificPackageVulnerability": true,
}

// codeScanTitle is the alert's rule name, unless that is a package scanner's
// category name: then the rule id (the CVE) and the package the message
// names, else the rule's description, else the rule id.
func codeScanTitle(a codeScanAlert) string {
	if !packageRuleNames[a.Rule.Name] {
		return a.Rule.Name
	}
	pkg := messageField(a.MostRecentInstance.Message.Text, "Package")
	switch {
	case a.Rule.ID != "" && pkg != "":
		return a.Rule.ID + " in " + pkg
	case a.Rule.Description != "":
		return a.Rule.Description
	case a.Rule.ID != "":
		return a.Rule.ID
	}
	return a.Rule.Name
}

// messageField is the value of a "Name: value" line in an alert message, ""
// when it has none.
func messageField(msg, name string) string {
	for line := range strings.SplitSeq(msg, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// descSuffix appends message text and file path to the description when present.
func descSuffix(msg, path string) string {
	if msg == "" && path == "" {
		return ""
	}
	var b strings.Builder
	if msg != "" {
		b.WriteString("\n\nInstance: ")
		b.WriteString(msg)
	}
	if path != "" {
		b.WriteString(" (")
		b.WriteString(path)
		b.WriteByte(')')
	}
	return b.String()
}

// coalesceTime returns t if non-zero, else fallback.
func coalesceTime(t, fallback time.Time) time.Time {
	if !t.IsZero() {
		return t
	}
	return fallback
}
