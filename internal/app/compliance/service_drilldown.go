package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// FindingReader lists findings ranked by score. finding.Service implements it.
type FindingReader interface {
	List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
}

// AssetReader reads assets by ID. asset.Service implements it.
type AssetReader interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

// WithDrilldown wires the per-resource drill-down of a failing check.
func (s *Service) WithDrilldown(findings FindingReader, assets AssetReader) *Service {
	s.drillFindings, s.drillAssets = findings, assets
	return s
}

// Drill-down page bounds.
const (
	DefaultResourcesPage = 25
	MaxResourcesPage     = 100
	// maxEvidenceValue bounds one evidence value; a longer one ends in "…".
	maxEvidenceValue = 400
)

// ErrCheckNotInControl: the check is not one of the control's checks.
var ErrCheckNotInControl = errors.New("compliance: check is not mapped to the control")

// ControlResources is one page of the open live findings of one of a
// control's checks, most urgent first (the findings list's score order), each
// with its resource, the evidence that fails it, the fix, the owner and any
// intended exception. The findings are the ones the control's state counts
// (finding.Filter.LiveOnly drops IaC declarations and verified-gone resources
// in SQL), one row per resource: a second finding on a resource already
// listed on the page is left out. The check's resources and intended counts
// mean what the control's do: the remaining failing resources, and those an
// exception sets aside.
func (s *Service) ControlResources(ctx context.Context, controlID, checkID, cursor string, limit int) (ResourcePage, error) {
	if s.drillFindings == nil || s.drillAssets == nil {
		return ResourcePage{}, errors.New("ControlResources: drill-down is not wired")
	}
	c, ok := controlByID(controlID)
	if !ok {
		return ResourcePage{}, fmt.Errorf("ControlResources %q: %w", controlID, ErrUnknownControl)
	}
	if !slices.Contains(c.CheckIDs, checkID) {
		return ResourcePage{}, fmt.Errorf("ControlResources %s/%s: %w", controlID, checkID, ErrCheckNotInControl)
	}
	if limit == 0 {
		limit = DefaultResourcesPage
	}
	if limit < 1 || limit > MaxResourcesPage {
		return ResourcePage{}, fmt.Errorf("%w: limit must be 1-%d", ErrInvalidPage, MaxResourcesPage)
	}
	exc, err := s.activeExceptions(ctx)
	if err != nil {
		return ResourcePage{}, fmt.Errorf("ControlResources: %w", err)
	}
	excepted := exc[controlID][checkID]
	check, err := s.checkCounts(ctx, controlID, checkID, excepted)
	if err != nil {
		return ResourcePage{}, fmt.Errorf("ControlResources: %w", err)
	}
	f := finding.Filter{CheckID: checkID, SortByScore: true, LiveOnly: true, Limit: limit, Cursor: cursor}
	page, err := s.drillFindings.List(ctx, f)
	if errors.Is(err, finding.ErrBadCursor) {
		return ResourcePage{}, fmt.Errorf("%w: invalid cursor", ErrInvalidPage)
	}
	if err != nil {
		return ResourcePage{}, fmt.Errorf("ControlResources: %w", err)
	}
	var kept []finding.Finding
	var ids []string
	listed := map[string]bool{}
	for _, fnd := range page {
		if fnd.ResourceID != "" {
			if listed[fnd.ResourceID] {
				continue
			}
			listed[fnd.ResourceID] = true
			ids = append(ids, fnd.ResourceID)
		}
		kept = append(kept, fnd)
	}
	assets, err := s.drillAssets.ByIDs(ctx, ids)
	if err != nil {
		return ResourcePage{}, fmt.Errorf("ControlResources: %w", err)
	}
	byID := map[string]asset.Asset{}
	for _, a := range assets {
		byID[a.ID] = a
	}
	out := ResourcePage{ControlID: controlID, Check: check, NextCursor: finding.NextCursor(page, f),
		Items: make([]ResourceFinding, 0, len(kept))}
	for _, fnd := range kept {
		a, known := byID[fnd.ResourceID]
		rf := s.resourceFinding(fnd, a, known)
		if e, set := excepted[fnd.ResourceID]; set && fnd.ResourceID != "" {
			rf.Intended = &e
		}
		out.Items = append(out.Items, rf)
	}
	return out, nil
}

// checkCounts is one check's FailingCheck for a control: its remaining failing
// resources, those an exception sets aside and how its findings were graded,
// as the control's rollup counts them. The resource IDs are read only when the check has an exception.
func (s *Service) checkCounts(ctx context.Context, controlID, checkID string, excepted map[string]Exception) (FailingCheck, error) {
	fc := s.failingCheck(checkID)
	live := map[string]bool{checkID: true}
	exc := map[string]map[string]Exception{}
	if len(excepted) > 0 {
		exc[checkID] = excepted
	}
	ev, err := s.readLiveEvidence(ctx, live, exceptionIndex{controlID: exc})
	if err != nil {
		return FailingCheck{}, fmt.Errorf("checkCounts: %w", err)
	}
	if _, open := ev.byCheck[checkID]; !open {
		fc.ResourcesKnown = true // no open live finding: nothing fails
		return fc, nil
	}
	ce := evidenceFor(Control{ID: controlID, CheckIDs: []string{checkID}}, live, ev, exc)
	fc.Resources, fc.ResourcesKnown, fc.Intended = ce.remaining[checkID], !ce.unknown[checkID], ce.intendedByCheck[checkID]
	fc.Graded = ce.graded[checkID]
	return fc, nil
}

func (s *Service) resourceFinding(fnd finding.Finding, a asset.Asset, known bool) ResourceFinding {
	rf := ResourceFinding{
		FindingID: fnd.ID, Title: fnd.Title, Severity: string(fnd.Severity), Score: fnd.Score, ScoreKnown: finding.ScoreKnown(fnd), ScoreBand: fnd.ScoreBand,
		MustFixClass: fnd.MustFixClass, MustFixReason: fnd.MustFixReason, KnownExploited: fnd.KnownExploited,
		ResourceID: fnd.ResourceID, ResourceName: fnd.ResourceName, ResourceType: fnd.ResourceType, Region: fnd.Region,
		Environment: fnd.Environment, OwnerTeam: fnd.OwnerTeam, OwnerSource: fnd.OwnerSource, OwnerConfidence: fnd.OwnerConfidence,
		Description: fnd.Description, Remediation: fnd.Remediation, FixTarget: fnd.FixTarget,
		FixInCode: strings.HasPrefix(fnd.FixTarget, "repo:"), AssetKnown: known,
	}
	if known {
		rf.AccountID = a.AccountID
		if rf.ResourceName == "" {
			rf.ResourceName = a.Name
		}
		if rf.Region == "" {
			rf.Region = a.Region
		}
	}
	rf.Evidence = s.evidenceOf(fnd, a, known)
	return rf
}

// evidenceOf is why one resource fails: the facts the check stamped on the
// finding, then the inventory values the check judged on the asset, so the
// reason is the resource's own data, never only the check's title.
func (s *Service) evidenceOf(fnd finding.Finding, a asset.Asset, known bool) []EvidenceItem {
	var out []EvidenceItem
	seen := map[string]bool{}
	keys := make([]string, 0, len(fnd.Metadata))
	for k := range fnd.Metadata {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := fnd.Metadata[k]
		if v == "" || strings.HasPrefix(k, "prov_") {
			continue
		}
		seen[k] = true
		out = append(out, EvidenceItem{Key: k, Value: evidenceValue(v), Source: EvidenceFinding})
	}
	if known && a.PublicIP != "" && !seen["public_ip"] {
		seen["public_ip"] = true
		out = append(out, EvidenceItem{Key: "public_ip", Value: a.PublicIP, Source: EvidenceInventory})
	}
	chk, ok := s.registry.ByID(fnd.CheckID)
	if !ok || !known {
		return out
	}
	for _, k := range slices.Concat(chk.RequiredKeys, chk.HookKeys) {
		if seen[k] {
			continue
		}
		seen[k] = true
		v, present := a.Metadata[k]
		if !present {
			out = append(out, EvidenceItem{Key: k, Value: "not collected", Source: EvidenceInventory})
			continue
		}
		out = append(out, EvidenceItem{Key: k, Value: evidenceValue(v), Source: EvidenceInventory})
	}
	return out
}

// ruleShape is a security-group or firewall rule as the collectors store it.
type ruleShape struct {
	Protocol string   `json:"protocol"`
	FromPort *int     `json:"from_port"`
	ToPort   *int     `json:"to_port"`
	CIDRs    []string `json:"cidrs"`
}

// evidenceValue renders one value for a person: a rule list as "tcp/22 from
// 0.0.0.0/0" lines, world-open rules first; anything else as stored, bounded.
func evidenceValue(v string) string {
	var rules []ruleShape
	if strings.HasPrefix(strings.TrimSpace(v), "[{") && json.Unmarshal([]byte(v), &rules) == nil && len(rules) > 0 && rules[0].CIDRs != nil {
		var world, other []string
		for _, r := range rules {
			line := ruleLine(r)
			if slices.ContainsFunc(r.CIDRs, func(c string) bool { return c == "0.0.0.0/0" || c == "::/0" }) {
				world = append(world, line)
			} else {
				other = append(other, line)
			}
		}
		v = strings.Join(slices.Concat(world, other), "; ")
	}
	if len(v) > maxEvidenceValue {
		return v[:maxEvidenceValue] + "…"
	}
	return v
}

func ruleLine(r ruleShape) string {
	proto := r.Protocol
	if proto == "-1" || proto == "" {
		proto = "all"
	}
	ports := "all ports"
	switch {
	case r.FromPort != nil && r.ToPort != nil && *r.FromPort == *r.ToPort:
		ports = strconv.Itoa(*r.FromPort)
	case r.FromPort != nil && r.ToPort != nil && (*r.FromPort > 0 || *r.ToPort < 65535) && *r.ToPort >= 0:
		ports = strconv.Itoa(*r.FromPort) + "-" + strconv.Itoa(*r.ToPort)
	}
	return proto + "/" + ports + " from " + strings.Join(r.CIDRs, ", ")
}
