package jobs

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"golang.org/x/mod/semver"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/nodejs"
	"github.com/vulngraph/vulngraph/internal/intel/updateinfo"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// NodeAdvisoryFetcher reads the runtime's complete advisory index.
type NodeAdvisoryFetcher interface {
	Fetch(context.Context) ([]nodejs.Advisory, error)
}

func (w *DistroAdvisoryWorker) refreshNode(ctx context.Context) error {
	if w.node == nil {
		return nil
	}
	scope := *w
	scope.sources = []updateinfo.Source{{Feed: "nodejs", Ecosystem: "Node.js"}}
	groups, inv, err := scope.inventory(ctx)
	if err != nil {
		return fmt.Errorf("node advisories: inventory: %w", err)
	}
	var packages []distroPkg
	for _, p := range groups["Node.js"] {
		if p.name == "node" {
			packages = append(packages, p)
		}
	}
	if len(packages) == 0 {
		if _, err := scope.reconcile(ctx, inv, nil, nil); err != nil {
			return fmt.Errorf("node advisories: reconcile: %w", err)
		}
		return nil
	}
	advisories, err := w.node.Fetch(ctx)
	if err != nil {
		return fmt.Errorf("node advisories: fetch: %w", err)
	}
	if len(advisories) == 0 {
		return fmt.Errorf("node advisories: empty feed")
	}
	found, err := matchNodeAdvisories(packages, advisories, time.Now())
	if err != nil {
		return fmt.Errorf("node advisories: match: %w", err)
	}
	for start := 0; start < len(found); start += distroAdvisoryRecordBatch {
		batch := found[start:min(start+distroAdvisoryRecordBatch, len(found))]
		carry := w.rekey.carry(ctx, batch)
		if err := w.findings.RecordObserved(ctx, batch); err != nil {
			return fmt.Errorf("node advisories: record: %w", err)
		}
		carry()
	}
	if len(found) > 0 {
		enqueueEnrich(ctx, found)
		if client, err := river.ClientFromContextSafely[pgx.Tx](ctx); err == nil {
			if _, err := client.Insert(ctx, RefreshKEVArgs{}, nil); err != nil {
				log.FromContext(ctx).Warn().Err(err).Msg("node advisories: could not enqueue kev refresh")
			}
		}
	}
	evaluated := make(map[string]bool, len(packages))
	for _, p := range packages {
		evaluated[p.purl] = true
	}
	if _, err := scope.reconcile(ctx, inv, evaluated, found); err != nil {
		return fmt.Errorf("node advisories: reconcile: %w", err)
	}
	enqueueVMVuln(ctx)
	enqueueBaseImages(ctx)
	return nil
}

func matchNodeAdvisories(packages []distroPkg, advisories []nodejs.Advisory, now time.Time) ([]finding.Finding, error) {
	byID := map[string]finding.Finding{}
	for _, p := range packages {
		if p.name != "node" {
			continue
		}
		for _, adv := range advisories {
			affected, fixed, err := adv.Match(p.version)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p.purl, err)
			}
			if !affected {
				continue
			}
			checks := adv.CVEs
			if len(checks) == 0 {
				checks = []string{"NODEJS-" + adv.ID}
			}
			for _, check := range checks {
				id := dbutil.DeterministicID(check, p.purl)
				severity := nodeSeverity(adv.Severity)
				checkFixed := fixed
				if old, ok := byID[id]; ok {
					if severityRank(old.Severity) > severityRank(severity) {
						severity = old.Severity
					}
					previous := old.Metadata["fixed_version"]
					if previous == "" || checkFixed == "" {
						checkFixed = ""
					} else if semver.Compare("v"+previous, "v"+checkFixed) > 0 {
						checkFixed = previous
					}
				}
				metadata := map[string]string{"advisory": "NODEJS-" + adv.ID, "advisory_source": "nodejs", "advisory_url": adv.URL}
				if checkFixed != "" {
					metadata["fixed_package"] = "node"
					metadata["fixed_version"] = checkFixed
				}
				if strings.HasPrefix(check, "CVE-") {
					metadata["cve"] = check
				}
				remediation := finding.NoFixedVersionRemediation
				if checkFixed != "" {
					remediation = fmt.Sprintf("Upgrade node to %s.", checkFixed)
				}
				byID[id] = finding.Finding{ID: id, Source: "supply_chain", Type: "vulnerable_dependency", Severity: severity,
					Title: fmt.Sprintf("%s in node", check), Description: strings.TrimSpace(adv.Description + "\n\n" + adv.Overview + "\n\n" + adv.URL),
					ResourceType: "package", ResourceID: p.purl, ResourceName: "node", Region: "global", CheckID: check,
					Remediation: remediation, DetectedAt: now, Metadata: metadata}
			}
		}
	}
	out := make([]finding.Finding, 0, len(byID))
	for _, f := range byID {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func nodeSeverity(severity string) finding.Severity {
	switch strings.ToLower(severity) {
	case "critical":
		return finding.SeverityCritical
	case "high":
		return finding.SeverityHigh
	case "medium", "moderate":
		return finding.SeverityMedium
	case "low":
		return finding.SeverityLow
	default:
		return finding.SeverityInfo
	}
}
