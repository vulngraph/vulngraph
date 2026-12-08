package assetctx

import (
	"context"
	"fmt"
	"slices"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// assetFindings reads the asset's findings: keyed by asset ID, plus the
// verified name-keyed sources (nameKeyedSources) for IAM principals. Any read
// failing fails the whole list — a partial list would undercount.
func (s *Service) assetFindings(ctx context.Context, a asset.Asset) ([]finding.Finding, error) {
	byID, err := s.findings.List(ctx, finding.Filter{ResourceID: a.ID, SortByScore: true, Limit: 100})
	if err != nil {
		return nil, fmt.Errorf("by id: %w", err)
	}
	byName, err := s.nameKeyedFindings(ctx, a, byID)
	if err != nil {
		return nil, fmt.Errorf("by name: %w", err)
	}
	all := append(byID, byName...)
	// The name-keyed rows are appended after the ID-keyed ones; a high-score
	// threat detection must not land behind lower-scoring findings.
	sort.SliceStable(all, func(i, j int) bool { return all[i].Score > all[j].Score })
	return all, nil
}

// nameKeyedSources lists the (finding source, resource type) pairs whose
// ResourceID is the resource NAME rather than its asset ID. Deliberately as
// narrow as internal/jobs' danglingJoinSpecs allowlist, and for the same reason
// inverted: asset names are NOT unique — every VPC has a security group named
// "default" — so a blanket name join would attribute one asset's findings to a
// same-named other and inflate the finding/critical/KEV counts an agent reads
// before deciding to act. aws_guardduty/iam_user is the one verified case
// (guardDutyResource returns AccessKeyDetails.UserName for it).
var nameKeyedSources = map[string][]string{
	"aws_guardduty": {"iam_user"},
}

// nameKeyedFindings fetches the findings that reference this asset by name
// instead of by ID, excluding any already present in have. Returns nothing for
// asset types outside nameKeyedSources, so the unique-name assumption is only
// ever made where it has been verified. A failed read is returned, never
// skipped: the skipped source is the one carrying the threat detection.
func (s *Service) nameKeyedFindings(ctx context.Context, a asset.Asset, have []finding.Finding) ([]finding.Finding, error) {
	if a.Name == "" || a.Name == a.ID {
		return nil, nil
	}
	// Only IAM principals: the name-keyed case is a role/user, and an ARN-keyed
	// asset of any other type must not pick up a same-named resource's findings.
	if a.Type != "iam_role" && a.Type != "iam_user" {
		return nil, nil
	}
	seen := make(map[string]bool, len(have))
	for _, f := range have {
		seen[f.ID] = true
	}
	var out []finding.Finding
	for source, types := range nameKeyedSources {
		matched, err := s.findings.List(ctx, finding.Filter{
			ResourceID: a.Name, Source: source, SortByScore: true, Limit: 100,
		})
		if err != nil {
			return nil, fmt.Errorf("nameKeyedFindings %s: %w", source, err)
		}
		for _, f := range matched {
			if seen[f.ID] || !slices.Contains(types, f.ResourceType) {
				continue
			}
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	return out, nil
}
