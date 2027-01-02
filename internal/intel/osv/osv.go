// Package osv is the OSV.dev supply-chain intel feed. OSV natively
// aggregates the GitHub Advisory Database (GHSA) plus the per-ecosystem
// databases (Go vulndb, PyPA, RustSec, …), so this one feed answers "which
// advisories affect this package version?" for the package assets the GitHub
// collector inventories. The API is keyless and unmetered; its only hard limit
// is 1000 queries per batch call.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/pkgversion"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const (
	defaultBaseURL = "https://api.osv.dev"
	httpTimeout    = 60 * time.Second
	// maxBatch is osv.dev's hard cap on queries per /v1/querybatch call.
	maxBatch = 1000
	// maxQueryPages bounds the per-package pagination walk at 100,000
	// advisories. Real packages come close to the old 10-page cap: an Ubuntu
	// 22.04 kernel source names ~10.5k advisories, so at 10 pages every kernel
	// read as partial on every run and was never stamped or reconciled. The
	// ids cost ~40 B each, so a package at the cap holds ~4 MB.
	maxQueryPages = 100
	// hydrateConcurrency bounds the /v1/vulns fan-out.
	hydrateConcurrency = 8
)

// Package identifies one package version in OSV's naming: Ecosystem is the OSV
// ecosystem ("npm", "PyPI", "Maven", …) and Name follows its conventions
// (Maven "group:artifact", Go module path, scoped npm name).
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

// Vuln is one advisory, reduced to what the supply-chain feed needs.
type Vuln struct {
	ID      string
	Aliases []string
	// Upstream is OSV's link from a DISTRO advisory to the vulnerability it
	// re-publishes. Distro records (DEBIAN-CVE-*, ALPINE-CVE-*, UBUNTU-CVE-*)
	// carry NO aliases at all — the CVE lives here — so reading only Aliases
	// leaves every OS-package finding without a CVE-shaped CheckID, and both
	// the KEV match and the EPSS lookup require that prefix.
	Upstream []string
	Summary  string
	Details  string
	// Severity is the record's own severity: its CVSS vector or GHSA label
	// (resolveSeverity). A distribution's rating of the CVE is read per package
	// by Hits, which prefers it for a distribution package.
	Severity finding.Severity
	// Disputed reports the CVE description's "** DISPUTED **" marker: the
	// vendor rejects that this is a vulnerability at all.
	Disputed bool

	affected []affectedPkg
	// scores is the record's severity[] as published: Ubuntu's priority is an
	// entry of type "Ubuntu" there, next to the NVD vector.
	scores    []severity
	withdrawn bool
	// noAffected reports that the record as published lists no affected[]
	// entry at all. It is read before a reduction (reducedFor) drops
	// affected, so the check never sees an emptied array.
	noAffected bool

	// reducedTo is the package a record was reduced for (reducedFor):
	// affected and scores are dropped, and fixed, rating and shipped hold
	// what FixedVersion, distroRating and shippedUnder answered for that
	// package. Asked about any other package, they answer "" and false. It
	// points at the waiting answer's Package, shared by all its records.
	reducedTo     *Package
	shipped       bool
	fixed, rating string
}

// CVE returns the advisory's first identity CVE for p (identityCVEs), or "" if
// it has none. A finding takes one CHECK id per CVE (CheckIDs); this one is the
// alias a MAL-* finding keeps in its metadata for KEV and EPSS, so it follows
// the same rule: a language package never takes an upstream CVE.
func (v Vuln) CVE(p Package) string {
	if cves := v.identityCVEs(p); len(cves) > 0 {
		return cves[0]
	}
	return ""
}

type affectedPkg struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string       `json:"type"`
		Repo   string       `json:"repo"`
		Events []rangeEvent `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
	// EcosystemSpecific.Urgency is the Debian security tracker's urgency for
	// this package in this release ("unimportant", "low", "not yet assigned").
	EcosystemSpecific struct {
		Urgency string `json:"urgency"`
	} `json:"ecosystem_specific"`
}

type rangeEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

func (e rangeEvent) version() string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	}
	return e.LastAffected
}

// Client queries the OSV.dev API.
type Client struct {
	client  *http.Client
	baseURL string
	// maxPending caps QueryEach's waiting answers: maxPendingBytes, lower in tests.
	maxPending int64
}

func NewClient() *Client {
	return &Client{client: safenet.New(httpTimeout), baseURL: defaultBaseURL, maxPending: maxPendingBytes}
}

// batchQuery / batchResult are the /v1/querybatch wire shapes. Results align
// with queries by index.
type batchPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type batchQuery struct {
	Package   *batchPackage `json:"package,omitempty"`
	Version   string        `json:"version,omitempty"`
	Commit    string        `json:"commit,omitempty"`
	PageToken string        `json:"page_token,omitempty"`
}

// MarshalJSON retains the existing package wire shape, including an empty
// version, while commit queries never carry package or version fields.
func (q batchQuery) MarshalJSON() ([]byte, error) {
	if q.Package != nil {
		return json.Marshal(struct {
			Package   *batchPackage `json:"package"`
			Version   string        `json:"version"`
			PageToken string        `json:"page_token,omitempty"`
		}{q.Package, q.Version, q.PageToken})
	}
	type wire batchQuery
	return json.Marshal(wire(q))
}

type batchResult struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// queryIDs resolves each package to its advisory IDs via /v1/querybatch,
// chunking to the API's 1000-query cap and draining per-query page tokens.
//
// partial lists packages whose id list is not the whole answer:
//   - packages OSV refused as an invalid ecosystem. Supported filters those out
//     up front, but its list is a snapshot: when OSV drops a family, the 400
//     names the offending query's index, and that one package is removed and
//     the page retried rather than the whole refresh failing;
//   - packages still holding a page token at maxQueryPages: their list stops
//     at the cap, and a truncated list read as complete would resolve the
//     unread advisories' findings as fixed.
func (c *Client) queryIDs(ctx context.Context, pkgs []Package) (out map[Package][]string, partial map[Package]bool, err error) {
	out = make(map[Package][]string)
	partial = map[Package]bool{}
	for start := 0; start < len(pkgs); start += maxBatch {
		chunk := pkgs[start:min(start+maxBatch, len(pkgs))]

		pending := make([]Package, 0, len(chunk))
		for _, p := range chunk {
			version, decodeErr := pkgversion.Decode(p.Version)
			if decodeErr == nil && pkgversion.IsExact(p.Ecosystem, version) {
				pending = append(pending, p)
			}
		}
		tokens := make([]string, len(pending))
		for page := 0; len(pending) > 0 && page < maxQueryPages; page++ {
			queries := make([]batchQuery, len(pending))
			for i, p := range pending {
				queries[i].Package = &batchPackage{}
				queries[i].Package.Ecosystem = targetFor(p.Ecosystem).queryEcosystem
				queries[i].Package.Name = p.Name
				queries[i].Version, _ = pkgversion.Decode(p.Version)
				queries[i].PageToken = tokens[i]
			}
			results, err := c.queryBatch(ctx, queries)
			var invalid *errInvalidQuery
			if errors.As(err, &invalid) && invalid.index < len(pending) {
				log.FromContext(ctx).Warn().Str("ecosystem", pending[invalid.index].Ecosystem).
					Msg("osv rejected an ecosystem missing from its served list — package excluded, batch retried")
				partial[pending[invalid.index]] = true
				pending = append(append([]Package(nil), pending[:invalid.index]...), pending[invalid.index+1:]...)
				tokens = append(append([]string(nil), tokens[:invalid.index]...), tokens[invalid.index+1:]...)
				page-- // the retry is the same page, not a new one
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			if len(results) != len(pending) {
				return nil, nil, fmt.Errorf("queryIDs: got %d results for %d queries", len(results), len(pending))
			}

			var nextPending []Package
			var nextTokens []string
			for i, res := range results {
				for _, v := range res.Vulns {
					if IsNPMSecurityHolder(pending[i].Ecosystem, pending[i].Version) && IsMalicious(v.ID) {
						continue
					}
					out[pending[i]] = append(out[pending[i]], v.ID)
				}
				if res.NextPageToken != "" {
					nextPending = append(nextPending, pending[i])
					nextTokens = append(nextTokens, res.NextPageToken)
				}
			}
			pending, tokens = nextPending, nextTokens
		}
		if len(pending) > 0 {
			log.FromContext(ctx).Warn().Int("packages", len(pending)).Int("max_pages", maxQueryPages).
				Msg("osv: advisory pagination hit the page cap — packages reported incomplete")
		}
		for _, p := range pending {
			partial[p] = true
		}
	}
	return out, partial, nil
}

// nameQuery is a /v1/querybatch query by package name alone: every advisory
// that names the package, at any version.
type nameQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
}

// Known reports which packages OSV names in at least one advisory, at any
// version, reading only the first page of each name-only query. An empty
// answer for a package at its version means "no advisory affects it" only for
// a name OSV knows; for one it does not, it means nothing.
func (c *Client) Known(ctx context.Context, pkgs []Package) (map[Package]bool, error) {
	known := map[Package]bool{}
	for start := 0; start < len(pkgs); start += maxBatch {
		chunk := pkgs[start:min(start+maxBatch, len(pkgs))]
		queries := make([]nameQuery, len(chunk))
		for i, p := range chunk {
			queries[i].Package.Ecosystem = targetFor(p.Ecosystem).queryEcosystem
			queries[i].Package.Name = p.Name
		}
		results, err := c.queryBatch(ctx, queries)
		if err != nil {
			return nil, fmt.Errorf("Known: %w", err)
		}
		if len(results) != len(chunk) {
			return nil, fmt.Errorf("Known: got %d results for %d queries", len(results), len(chunk))
		}
		for i, res := range results {
			if len(res.Vulns) > 0 {
				known[chunk[i]] = true
			}
		}
	}
	return known, nil
}

// errInvalidQuery is OSV's 400 for one unacceptable query in a batch:
// {"code":3,"message":"error in query at index 7: ... invalid ecosystem"}.
type errInvalidQuery struct{ index int }

func (e *errInvalidQuery) Error() string {
	return fmt.Sprintf("osv: invalid ecosystem in query %d", e.index)
}

// parseInvalidQuery recognises the invalid-ecosystem 400 body; nil otherwise.
func parseInvalidQuery(body []byte) *errInvalidQuery {
	var msg struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &msg) != nil || !strings.Contains(msg.Message, "invalid ecosystem") {
		return nil
	}
	var idx int
	if _, err := fmt.Sscanf(msg.Message, "error in query at index %d", &idx); err != nil || idx < 0 {
		return nil
	}
	return &errInvalidQuery{index: idx}
}

func (c *Client) queryBatch(ctx context.Context, queries any) ([]batchResult, error) {
	payload, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, fmt.Errorf("queryBatch: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("queryBatch: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("queryBatch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusBadRequest {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if inv := parseInvalidQuery(raw); inv != nil {
			return nil, inv
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("queryBatch: unexpected status %d", resp.StatusCode)
	}

	var body struct {
		Results []*batchResult `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("queryBatch: decode: %w", err)
	}
	results := make([]batchResult, 0, len(body.Results))
	for i, result := range body.Results {
		if result == nil {
			return nil, fmt.Errorf("queryBatch: null result at index %d", i)
		}
		for _, vuln := range result.Vulns {
			if vuln.ID == "" {
				return nil, fmt.Errorf("queryBatch: missing advisory ID at index %d", i)
			}
		}
		results = append(results, *result)
	}
	return results, nil
}

func (c *Client) getVuln(ctx context.Context, id string) (Vuln, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return Vuln{}, fmt.Errorf("getVuln: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return Vuln{}, fmt.Errorf("getVuln: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Vuln{}, fmt.Errorf("getVuln: %s: unexpected status %d", id, resp.StatusCode)
	}
	v, err := ParseVuln(resp.Body)
	if err != nil {
		return Vuln{}, fmt.Errorf("getVuln: %w", err)
	}
	// The decoder stops at the record's end; reading the rest lets an
	// HTTP/1.1 connection be reused for the next of a pass's advisories.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if v.ID != id {
		return Vuln{}, fmt.Errorf("getVuln: requested %q, received advisory %q", id, v.ID)
	}
	return v, nil
}

// ParseVuln decodes one OSV record (the /v1/vulns/{id} body).
func ParseVuln(r io.Reader) (Vuln, error) {
	var body struct {
		ID        string        `json:"id"`
		Withdrawn *time.Time    `json:"withdrawn"`
		Aliases   []string      `json:"aliases"`
		Upstream  []string      `json:"upstream"`
		Summary   string        `json:"summary"`
		Details   string        `json:"details"`
		Affected  []affectedPkg `json:"affected"`
		Severity  []severity    `json:"severity"`
		// DatabaseSpecific.Severity is GHSA's qualitative label. It is null on
		// every non-GHSA record, which is why it cannot be the only severity input.
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	if err := json.NewDecoder(r).Decode(&body); err != nil {
		return Vuln{}, fmt.Errorf("ParseVuln: decode: %w", err)
	}
	return Vuln{
		ID:        body.ID,
		Aliases:   body.Aliases,
		Upstream:  body.Upstream,
		Summary:   CleanSummary(body.Summary),
		Details:   body.Details,
		Severity:  resolveSeverity(body.ID, body.DatabaseSpecific.Severity, body.Severity),
		Disputed:  isDisputed(body.Summary) || isDisputed(body.Details),
		affected:  body.Affected,
		scores:    body.Severity,
		withdrawn: body.Withdrawn != nil,

		noAffected: len(body.Affected) == 0,
	}, nil
}

// pastedHeading is a markdown section heading pasted onto the end of an
// advisory's one-line summary, set off by the run of spaces or the line break
// the paste left: GHSA-xmj3-9gf7-h52w's summary ends "…legacy wheel
// installation  Description". A single space before the word is prose ("XSS
// in the package Description"), not a paste.
var pastedHeading = regexp.MustCompile(`(?:[ \t]{2,}|[ \t]*\r?\n[\s#]*)(?:Description|Summary|Details|Impact|Overview)\s*:?\s*$`)

// CleanSummary is an advisory summary as a finding title: a section heading
// pasted onto its end is dropped and runs of whitespace read as one space.
func CleanSummary(summary string) string {
	return strings.Join(strings.Fields(pastedHeading.ReplaceAllString(summary, "")), " ")
}

// IsMalicious reports whether an advisory ID comes from the OpenSSF Malicious
// Packages database. Those IDs are MAL-<year>-<n>, and OSV.dev serves them from
// the same query endpoint as ordinary vulnerability advisories, interleaved,
// so they arrive through the ordinary query path and are told apart by ID.
func IsMalicious(advisoryID string) bool {
	return strings.HasPrefix(advisoryID, "MAL-")
}

// IsNPMSecurityHolder identifies the npm security-holding release.
func IsNPMSecurityHolder(ecosystem, version string) bool {
	decoded, err := pkgversion.Decode(version)
	return err == nil && strings.EqualFold(ecosystem, "npm") && strings.EqualFold(strings.TrimSpace(decoded), "0.0.1-security")
}

// severity is one entry of OSV's top-level `severity` array. Type is the scoring
// system ("CVSS_V3", "CVSS_V4", or a vendor label like "Ubuntu"); Score is that
// system's vector or value.
type severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// resolveSeverity picks a finding severity for an advisory.
//
// GHSA's qualitative label wins when present — it is a human-reviewed judgement
// on the advisory as a whole. Everything else is scored from the top-level CVSS
// vector, which is where the DISTRO databases publish severity:
// database_specific is null on DEBIAN-CVE-*/ALPINE-CVE-*/UBUNTU-CVE-* records
// while severity[] carries a CVSS_V3 vector. Reading only the GHSA field
// would default every one of those advisories to medium — no Debian finding
// could ever be high or critical.
//
// A vector we cannot score (or a vendor label) still falls back to medium:
// present but unranked input is not a reason to page or to bury.
//
// MAL-* is decided before either. Those are OpenSSF Malicious Packages
// advisories — "this published version contains malicious code": hijacked
// releases, credential stealers, install-script backdoors. They carry no CVSS
// vector and no GHSA label, because there is nothing to score: the package is
// not vulnerable, it is hostile. Both branches below would therefore miss them
// and drop them to the medium default, putting every one in the monitor band
// at low scores with a blank must_fix_class.
//
// A dependency on a known-malicious release is an assumed compromise of whatever
// installed it, so it is critical by construction rather than by measurement.
func resolveSeverity(advisoryID, ghsaLabel string, scores []severity) finding.Severity {
	if IsMalicious(advisoryID) {
		return finding.SeverityCritical
	}
	if ghsaLabel != "" {
		return mapSeverity(ghsaLabel)
	}
	best, found := 0.0, false
	for _, s := range scores {
		var base float64
		var ok bool
		switch strings.ToUpper(s.Type) {
		case "CVSS_V3":
			base, ok = cvss3BaseScore(s.Score)
		case "CVSS_V4":
			base, ok = cvss4BaseScore(s.Score)
		}
		if ok && (!found || base > best) {
			best, found = base, true
		}
	}
	if found {
		return severityForBaseScore(best)
	}
	return finding.SeverityMedium
}

// severityForBaseScore maps a CVSS base score to its qualitative band, using the
// CVSS v3.1 §5 rating scale verbatim.
func severityForBaseScore(base float64) finding.Severity {
	switch {
	case base >= 9.0:
		return finding.SeverityCritical
	case base >= 7.0:
		return finding.SeverityHigh
	case base >= 4.0:
		return finding.SeverityMedium
	case base > 0:
		return finding.SeverityLow
	default:
		return finding.SeverityInfo
	}
}

// mapSeverity normalizes GHSA's severity labels to finding severities. An
// advisory without one (some non-GHSA sources) defaults to medium — present
// but unranked input is not a reason to page or to bury.
func mapSeverity(s string) finding.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return finding.SeverityCritical
	case "HIGH":
		return finding.SeverityHigh
	case "LOW":
		return finding.SeverityLow
	default:
		return finding.SeverityMedium
	}
}
