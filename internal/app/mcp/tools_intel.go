package mcp

// Read-only views of the threat-intel surfaces: the domains being watched for
// lookalikes and the phishing candidates found for them. Neither REST route
// has a read by id, so there is a list tool for each and no get tool.
// Confirming or dismissing a candidate is a person's, through the admin-only
// POST routes. Both lists span the whole estate, so a credential limited to
// some accounts is refused.

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/intel"
)

// IntelReader reads the monitored domains and phishing candidates. *intel.Service implements it.
type IntelReader interface {
	ListDomains(ctx context.Context) ([]intel.MonitoredDomain, error)
	ListCandidates(ctx context.Context, status intel.CandidateStatus) ([]intel.PhishingCandidate, int, error)
}

// WithIntel registers the read-only list_intel_domains and list_phishing_candidates tools.
func (h *Handler) WithIntel(r IntelReader) *Handler {
	h.register(tool{
		Name: "list_intel_domains",
		Description: "The domains monitored for lookalikes, as GET /api/intel/domains: each with its id, the domain and when monitoring began. " +
			"These are the domains phishing candidates are matched against.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			domains, err := r.ListDomains(ctx)
			if err != nil {
				return nil, fmt.Errorf("list_intel_domains: %w", err)
			}
			return intel.NewDomainsResponse(domains), nil
		},
	})
	h.register(tool{
		Name: "list_phishing_candidates",
		Description: "Lookalike domains found for the monitored domains, as GET /api/intel/phishing: the candidate and the domain it imitates, the certificate issuer and dates, " +
			"its similarity score, the AI triage verdict with its confidence and reasoning, and who cleared it. " +
			"status is pending (the default: genuinely suspected, awaiting a person), confirmed, dismissed (a person said no) or auto_dismissed (cleared without a person). " +
			"total is the true count for the status; the list is capped, so total may exceed the candidates returned. " +
			"The triage verdict is a machine's opinion, not a finding. Read only: only a person confirms or dismisses.",
		InputSchema: objSchema(map[string]any{"status": strProp("pending (default), confirmed, dismissed or auto_dismissed")}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			raw, err := optionalString(args, "status")
			if err != nil {
				return nil, fmt.Errorf("list_phishing_candidates: %w", err)
			}
			status := intel.CandidateStatus(raw)
			switch status {
			case "", intel.StatusPending, intel.StatusConfirmed, intel.StatusDismissed, intel.StatusAutoDismissed:
			default:
				return nil, fmt.Errorf("list_phishing_candidates: %w: status must be one of pending, confirmed, dismissed, auto_dismissed", errInvalidParams)
			}
			candidates, total, err := r.ListCandidates(ctx, status)
			if err != nil {
				return nil, fmt.Errorf("list_phishing_candidates: %w", err)
			}
			return intel.NewCandidatesResponse(candidates, total), nil
		},
	})
	return h
}
