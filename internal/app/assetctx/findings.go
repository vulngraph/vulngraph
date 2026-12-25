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
// failing fails the whole list — a partial list would undercount. The list
// holds at most findingsReadLimit ID-keyed findings, the worst first; tally
// counts every finding, paging on past the list, so the summary states the
// asset's total and severity counts rather than the listed ones'.
func (s *Service) assetFindings(ctx context.Context, a asset.Asset) (list []finding.Finding, tally findingTally, err error) {
	byID, err := s.findings.List(ctx, finding.Filter{ResourceID: a.ID, SortByScore: true, Limit: findingsReadLimit})
	if err != nil {
		return nil, findingTally{}, fmt.Errorf("by id: %w", err)
	}
	byName, nameAtLeast, err := s.nameKeyedFindings(ctx, a, byID)
	if err != nil {
		return nil, findingTally{}, fmt.Errorf("by name: %w", err)
	}
	// A new slice: sorting in byID's backing array would move the row the
	// tally's cursor resumes after.
	all := slices.Concat(byID, byName)
	// The name-keyed rows are appended after the ID-keyed ones; a high-score
	// threat detection must not land behind lower-scoring findings.
	sort.SliceStable(all, func(i, j int) bool { return all[i].Score > all[j].Score })
	tally = findingTally{listed: len(all), complete: !nameAtLeast}
	tally.add(all)
	if len(byID) >= findingsReadLimit {
		complete, err := s.tallyPastPage(ctx, a.ID, byID[len(byID)-1], &tally)
		if err != nil {
			return nil, findingTally{}, fmt.Errorf("tally: %w", err)
		}
		tally.complete = tally.complete && complete
	}
	return all, tally, nil
}

// findingsReadLimit bounds each findings read.
const findingsReadLimit = 100

// findingTallyLimit bounds how many findings an asset's tally counts: past
// it the total is a lower bound.
const findingTallyLimit = 2000

// findingTally counts an asset's findings, listed or not. complete is false
// when the count stopped at a read limit, so total is a lower bound.
type findingTally struct {
	total, critical, kev, listed int
	complete                     bool
}

func (t *findingTally) add(fs []finding.Finding) {
	for _, f := range fs {
		t.total++
		if f.Severity == finding.SeverityCritical {
			t.critical++
		}
		if f.KnownExploited {
			t.kev++
		}
	}
}

// tallyPastPage pages on through the asset's ID-keyed findings after last, in
// the same score order, adding each page to t. complete is true once a short
// page ends them, false when findingTallyLimit stopped the count first.
func (s *Service) tallyPastPage(ctx context.Context, assetID string, last finding.Finding, t *findingTally) (complete bool, err error) {
	cursor := finding.EncodeCursor(last, true)
	for t.total < findingTallyLimit {
		page, err := s.findings.List(ctx, finding.Filter{ResourceID: assetID, SortByScore: true, Limit: findingsReadLimit, Cursor: cursor})
		if err != nil {
			return false, fmt.Errorf("tallyPastPage: %w", err)
		}
		t.add(page)
		if len(page) < findingsReadLimit {
			return true, nil
		}
		cursor = finding.EncodeCursor(page[len(page)-1], true)
	}
	return false, nil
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
func (s *Service) nameKeyedFindings(ctx context.Context, a asset.Asset, have []finding.Finding) (out []finding.Finding, atLeast bool, err error) {
	if a.Name == "" || a.Name == a.ID {
		return nil, false, nil
	}
	// Only IAM principals: the name-keyed case is a role/user, and an ARN-keyed
	// asset of any other type must not pick up a same-named resource's findings.
	if a.Type != "iam_role" && a.Type != "iam_user" {
		return nil, false, nil
	}
	seen := make(map[string]bool, len(have))
	for _, f := range have {
		seen[f.ID] = true
	}
	for source, types := range nameKeyedSources {
		matched, err := s.findings.List(ctx, finding.Filter{
			ResourceID: a.Name, Source: source, SortByScore: true, Limit: findingsReadLimit,
		})
		if err != nil {
			return nil, false, fmt.Errorf("nameKeyedFindings %s: %w", source, err)
		}
		atLeast = atLeast || len(matched) >= findingsReadLimit
		for _, f := range matched {
			if seen[f.ID] || !slices.Contains(types, f.ResourceType) {
				continue
			}
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	return out, atLeast, nil
}
