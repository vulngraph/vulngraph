package imagevuln

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/intel/osv"
)

// OSVAdapter adapts osv.Client to VulnQuerier, batched: one
// Query call resolves every package in an image, preserving severity + fixed
// version.
type OSVAdapter struct{ Client *osv.Client }

// errOSVIncomplete: OSV answered, but not in full — an advisory failed to
// hydrate or a package's ecosystem was refused. The answer is a lower bound, and
// a scanner that published it would call the missing advisories clean.
var errOSVIncomplete = errors.New("osv: advisory lookup incomplete")

func (a OSVAdapter) VulnsFor(ctx context.Context, pkgs []Package) (map[Package][]Vuln, error) {
	osvPkgs := make([]osv.Package, len(pkgs))
	for i, p := range pkgs {
		osvPkgs[i] = osv.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
	}
	res, incomplete, err := a.Client.Query(ctx, osvPkgs)
	if err != nil {
		return nil, err
	}
	if len(incomplete) > 0 {
		return nil, fmt.Errorf("%w: %d of %d packages", errOSVIncomplete, len(incomplete), len(pkgs))
	}
	out := make(map[Package][]Vuln, len(res))
	for op, vulns := range res {
		ip := Package{Ecosystem: op.Ecosystem, Name: op.Name, Version: op.Version}
		for _, h := range osv.Hits(op, vulns) {
			title, description := h.Describe(op.Name)
			v := Vuln{
				CheckID:      h.CheckID,
				Advisory:     h.Advisory(),
				AdvisoryMeta: h.Metadata(),
				Title:        title,
				Description:  description,
				Severity:     h.Severity,
				FixedVersion: h.FixedVersion(op),
			}
			if osv.IsMalicious(h.CheckID) {
				v.CVE = h.Vuln.CVE(op)
			}
			out[ip] = append(out[ip], v)
		}
	}
	return out, nil
}

// VulnsForCommits matches git revisions without applying package filters.
func (a OSVAdapter) VulnsForCommits(ctx context.Context, commits []string) (map[string][]Vuln, error) {
	res, incomplete, err := a.Client.QueryCommits(ctx, commits)
	if err != nil {
		return nil, fmt.Errorf("VulnsForCommits: %w", err)
	}
	if len(incomplete) > 0 {
		return nil, fmt.Errorf("%w: %d of %d commits", errOSVIncomplete, len(incomplete), len(commits))
	}
	out := make(map[string][]Vuln, len(res))
	for commit, vulns := range res {
		for _, h := range osv.Hits(osv.Package{}, vulns) {
			repo := h.GitRepo()
			label := repo
			if label == "" {
				label = commitUnknownLabel
			}
			title, description := h.Describe(label)
			v := Vuln{CheckID: h.CheckID, Advisory: h.Advisory(), AdvisoryMeta: h.Metadata(),
				Title: title, Description: description, Severity: h.Severity, SourceRepo: repo}
			if fixed := h.FixedCommits(); len(fixed) == 1 {
				v.FixedCommit = fixed[0]
			}
			if osv.IsMalicious(h.CheckID) {
				v.CVE = h.Vuln.CVE(osv.Package{})
			}
			out[commit] = append(out[commit], v)
		}
	}
	return out, nil
}
