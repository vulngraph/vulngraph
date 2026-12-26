package costdata

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ResourceFindings reads the findings on a set of resources. *finding.Service
// implements it.
type ResourceFindings interface {
	ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// WithResourceFindings wires the finding read that links a DNS record behind
// an idle resource to its subdomain-takeover finding. Without it every such
// link reads DNSFindingsKnown false.
func (s *Service) WithResourceFindings(f ResourceFindings) *Service { s.findings = f; return s }

// takeoverCheckIDs are the subdomain-takeover checks (SEC-DNS-1.1) whose
// finding is raised on a dns_record asset (internal/checks hygiene.go and
// cloudflare.go). TestTakeoverCheckIDsAreRegistered pins them.
var takeoverCheckIDs = map[string]bool{
	"dns-cname-takeover-risk":                     true,
	"dns-wildcard-cname-takeover-risk":            true,
	"gcp-dns-cname-takeover-risk":                 true,
	"gcp-dns-wildcard-cname-takeover-risk":        true,
	"cloudflare-dns-cname-takeover-risk":          true,
	"cloudflare-dns-wildcard-cname-takeover-risk": true,
}

// DNS notes on an idle item.
const (
	dnsDanglingNote = "DNS still points here: dangling record, subdomain takeover risk once this resource is released or deleted. " +
		"Delete or repoint the record first."
	dnsNoFindingGap = " No subdomain-takeover finding is open on it because its target still exists: the check joins the record to " +
		"the inventory and raises one only once the target is gone, so releasing or deleting this resource first opens the takeover."
	dnsFindingsUnknown = " Whether a subdomain-takeover finding is open on it is unknown: the finding read failed."
	dnsUnknownPrefix   = "Whether DNS still points here is unknown: "
)

// linkTakeoverFindings attaches each DNS record's open takeover finding and
// writes every item's DNS note. A failed finding read leaves the records
// listed with DNSFindingsKnown false, never "no finding".
func (s *Service) linkTakeoverFindings(ctx context.Context, rep *OpportunityReport) {
	var ids []string
	for _, o := range rep.Items {
		for _, r := range o.DNSRecords {
			ids = append(ids, r.RecordID)
		}
	}
	known := false
	byRecord := map[string]finding.Finding{}
	if len(ids) > 0 && s.findings != nil {
		slices.Sort(ids)
		fs, err := s.findings.ByResourceIDs(ctx, slices.Compact(ids))
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("idle DNS link: takeover finding read failed; findings unknown")
		} else {
			known = true
			byRecord = openTakeoverFindings(fs)
		}
	}
	for i := range rep.Items {
		o := &rep.Items[i]
		if len(o.DNSRecords) > 0 {
			o.DNSFindingsKnown = known
			for j := range o.DNSRecords {
				if f, ok := byRecord[o.DNSRecords[j].RecordID]; ok {
					o.DNSRecords[j].FindingID, o.DNSRecords[j].CheckID = f.ID, f.CheckID
				}
			}
		}
		o.DNSNote = dnsNote(*o)
	}
}

// openTakeoverFindings keeps the open takeover finding of each record, the
// lowest id when several are open.
func openTakeoverFindings(fs []finding.Finding) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, f := range fs {
		if !takeoverCheckIDs[f.CheckID] || !f.ResolvedAt.IsZero() {
			continue
		}
		if cur, ok := out[f.ResourceID]; !ok || f.ID < cur.ID {
			out[f.ResourceID] = f
		}
	}
	return out
}

// dnsNote says what an item's DNS link means: unknown, a dangling record with
// the takeover check's gap stated, or nothing when no record resolves to it.
func dnsNote(o Opportunity) string {
	if !o.DNSKnown {
		return dnsUnknownPrefix + o.DNSUnknownReason + "."
	}
	if len(o.DNSRecords) == 0 {
		return ""
	}
	note := dnsDanglingNote
	switch {
	case !o.DNSFindingsKnown:
		note += dnsFindingsUnknown
	case !slices.ContainsFunc(o.DNSRecords, func(r DNSRecordLink) bool { return r.FindingID != "" }):
		note += dnsNoFindingGap
	}
	return note
}
