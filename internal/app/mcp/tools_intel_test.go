package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/intel"
)

type fakeIntel struct {
	domains   []intel.MonitoredDomain
	cands     []intel.PhishingCandidate
	total     int
	domErr    error
	candErr   error
	gotStatus *intel.CandidateStatus
	log       *reads
}

func (f fakeIntel) ListDomains(context.Context) ([]intel.MonitoredDomain, error) {
	f.log.add("ListDomains")
	return f.domains, f.domErr
}

func (f fakeIntel) ListCandidates(_ context.Context, status intel.CandidateStatus) ([]intel.PhishingCandidate, int, error) {
	f.log.add("ListCandidates")
	*f.gotStatus = status
	return f.cands, f.total, f.candErr
}

func sampleIntel() fakeIntel {
	seen := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	confirmed := seen.Add(time.Hour)
	var status intel.CandidateStatus
	return fakeIntel{
		domains: []intel.MonitoredDomain{{ID: "d1", Domain: "example.com", CreatedAt: seen}},
		cands: []intel.PhishingCandidate{
			{ID: "c1", Domain: "examp1e.com", MonitoredDomain: "example.com", Source: "crt_sh", SimilarityScore: 0.93, Issuer: "Some CA",
				NotBefore: seen, NotAfter: seen.Add(90 * 24 * time.Hour), Status: intel.StatusConfirmed, AIIsPhishing: true, AIConfidence: 0.8,
				AIReasoning: "mimics the login page", TriageSource: intel.TriageSource("llm"), DetectedAt: seen, ConfirmedBy: "a@b.example", ConfirmedAt: &confirmed},
		},
		total: 120, gotStatus: &status, log: &reads{},
	}
}

func TestListIntelDomains_MatchesRESTShape(t *testing.T) {
	f := sampleIntel()
	h := newHandler().WithIntel(f)
	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_intel_domains", nil))
	require.Equal(t, asMap(t, intel.NewDomainsResponse(f.domains)), got)
	require.Equal(t, []string{"ListDomains"}, f.log.got())
}

func TestListIntelDomains_NoneIsAnEmptyListAndFailureIsAnError(t *testing.T) {
	var status intel.CandidateStatus
	h := newHandler().WithIntel(fakeIntel{gotStatus: &status, log: &reads{}})
	require.Equal(t, []any{}, fencedBody(t, callTool(t, viewerCtx(), h, "list_intel_domains", nil))["domains"])

	broken := newHandler().WithIntel(fakeIntel{domErr: errors.New("pg down"), gotStatus: &status, log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), broken, "list_intel_domains", nil))
}

func TestListPhishingCandidates_MatchesRESTShapeAndKeepsTheTrueTotal(t *testing.T) {
	f := sampleIntel()
	h := newHandler().WithIntel(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_phishing_candidates", map[string]any{"status": "confirmed"}))
	require.Equal(t, asMap(t, intel.NewCandidatesResponse(f.cands, 120)), got)
	require.Equal(t, intel.StatusConfirmed, *f.gotStatus)
	require.EqualValues(t, 120, got["total"], "total is the population for the status, not the page")
	require.Len(t, got["candidates"], 1)

	callTool(t, viewerCtx(), h, "list_phishing_candidates", nil)
	require.Equal(t, intel.CandidateStatus(""), *f.gotStatus, "no status leaves the default (pending) to the service, as REST does")
}

func TestListPhishingCandidates_InvalidStatusNeverReachesTheReader(t *testing.T) {
	f := sampleIntel()
	h := newHandler().WithIntel(f)
	for name, args := range map[string]map[string]any{
		"unknown status": {"status": "maybe"},
		"wrong type":     {"status": 3},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "list_phishing_candidates", args), codeInvalidParams)
		})
	}
	require.Empty(t, f.log.got())
}

func TestListPhishingCandidates_FailureIsAnErrorNotAnEmptyList(t *testing.T) {
	f := sampleIntel()
	f.candErr = errors.New("clickhouse down")
	requireToolError(t, callTool(t, viewerCtx(), newHandler().WithIntel(f), "list_phishing_candidates", nil))
}

func TestIntelTools_RefusedToAccountLimitedCallers(t *testing.T) {
	h := newHandler().WithIntel(sampleIntel())
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_intel_domains", nil)
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_phishing_candidates", nil)
}
