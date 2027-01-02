package nodejs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const feedURL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
const maxFeedBytes = 16 << 20

// Advisory is a core advisory and its parsed version ranges.
type Advisory struct {
	ID                  string   `json:"-"`
	CVEs                []string `json:"cve"`
	Vulnerable          string   `json:"vulnerable"`
	Patched             string   `json:"patched"`
	Description         string   `json:"description"`
	Overview            string   `json:"overview"`
	Severity            string   `json:"severity"`
	URL                 string   `json:"ref"`
	vulnerable, patched [][]versionRange
}

// Client downloads the advisory index through a bounded HTTP client.
type Client struct {
	http *http.Client
	url  string
}

// NewClient constructs the default public-feed client.
func NewClient() *Client { return &Client{http: safenet.New(45 * time.Second), url: feedURL} }

// Fetch reads and validates the entire index.
func (c *Client) Fetch(ctx context.Context) ([]Advisory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, fmt.Errorf("Fetch: request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Fetch: status %d", resp.StatusCode)
	}
	advisories, err := Parse(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("Fetch: %w", err)
	}
	return advisories, nil
}

// Parse validates the index and every range before returning any advisories.
func Parse(r io.Reader) ([]Advisory, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFeedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("Parse: read: %w", err)
	}
	if len(data) > maxFeedBytes {
		return nil, fmt.Errorf("Parse: feed exceeds size cap")
	}
	var entries map[string]Advisory
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("Parse: %w", err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("Parse: empty advisory feed")
	}
	out := make([]Advisory, 0, len(entries))
	for id, a := range entries {
		if id == "" || a.Vulnerable == "" {
			return nil, fmt.Errorf("Parse: missing identity or affected range")
		}
		a.ID = id
		a.Vulnerable = strings.TrimSpace(a.Vulnerable)
		a.Patched = strings.TrimSpace(a.Patched)
		a.vulnerable, err = parseExpression(a.Vulnerable)
		if err != nil {
			return nil, fmt.Errorf("Parse: advisory %s vulnerable: %w", id, err)
		}
		if a.Patched != "" && a.Patched != "^0.0.0" && a.Patched != "<0.0.0" {
			a.patched, err = parseExpression(a.Patched)
			if err != nil {
				return nil, fmt.Errorf("Parse: advisory %s patched: %w", id, err)
			}
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Match reports whether a version is affected and its branch-specific fix.
func (a Advisory) Match(version string) (bool, string, error) {
	v := "v" + strings.TrimPrefix(version, "v")
	if !semver.IsValid(v) || semver.Canonical(v) != v {
		return false, "", fmt.Errorf("invalid runtime version %q", version)
	}
	if !matches(a.vulnerable, v) || matches(a.patched, v) {
		return false, "", nil
	}
	var fixed string
	for _, clause := range a.patched {
		for _, r := range clause {
			if r.lower == "" || r.lowerExclusive || !matches([][]versionRange{clause}, r.lower) ||
				semver.Major(r.lower) != semver.Major(v) || semver.Compare(r.lower, v) <= 0 {
				continue
			}
			if semver.Major(v) == "v0" && semver.MajorMinor(v) != semver.MajorMinor(r.lower) {
				continue
			}
			if fixed == "" || semver.Compare(r.lower, fixed) < 0 {
				fixed = r.lower
			}
		}
	}
	return true, strings.TrimPrefix(fixed, "v"), nil
}
