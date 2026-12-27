package jobs

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
)

// Closure requires a complete observation from the corresponding producer.
func TestResponseCompletenessGuardDutyCompletenessControlsClosure(t *testing.T) {
	for _, complete := range []bool{false, true} {
		name := "incomplete"
		var scopes []collect.ScopeEnumeration
		if complete {
			name = "complete"
			scopes = []collect.ScopeEnumeration{gdScope("us-east-1")}
		}
		t.Run(name, func(t *testing.T) {
			store := &fakeProviderReconciler{stored: []finding.Finding{gdStored("missing", "us-east-1", "threat", "connector")}}
			reconcileGuardDutyFindings(t.Context(), store, "connector", scopes, nil)
			if complete {
				require.Equal(t, finding.ReasonProviderClosed, store.reasonByID["missing"])
			} else {
				require.Empty(t, store.resolved)
			}
		})
	}
}

func TestResponseCompletenessOSVCompletenessControlsClosure(t *testing.T) {
	for _, complete := range []bool{false, true} {
		name := "incomplete"
		if complete {
			name = "complete"
		}
		t.Run(name, func(t *testing.T) {
			pkg := osv.Package{Ecosystem: "Rocky Linux:9", Name: "openssl", Version: "1.0"}
			purl := "pkg:rpm/rocky/openssl@1.0"
			store := &fakeFindingStore{list: []finding.Finding{{ID: "missing", Source: "supply_chain", ResourceType: "package", ResourceID: purl}}}
			worker := &OSVWorker{findings: store}
			_, _, err := worker.reconcileSupplyChain(t.Context(), packageInventory{ids: map[string]bool{purl: true}, listedAt: time.Now()},
				reconcileScope{purlFor: map[osv.Package][]string{pkg: {purl}}, incomplete: map[osv.Package]bool{pkg: !complete}}, nil)
			require.NoError(t, err)
			if complete {
				require.Equal(t, finding.ReasonFixed, store.reasons["missing"])
			} else {
				require.Empty(t, store.resolved)
			}
		})
	}
}
