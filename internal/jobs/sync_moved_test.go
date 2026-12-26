package jobs

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

type memAlerts struct {
	states map[string]enrichcache.AlertState
}

func (m *memAlerts) AlertState(_ context.Context, id string) (enrichcache.AlertState, error) {
	s, ok := m.states[id]
	if !ok {
		return enrichcache.AlertState{}, enrichcache.ErrNotFound
	}
	return s, nil
}

func (m *memAlerts) RecordAlert(_ context.Context, a enrichcache.AlertState) error {
	m.states[a.FindingID] = a
	return nil
}

// A Cloud DNS record re-keyed by type keeps its findings' suppressions and
// alert episodes: the finding on the old id hands both to the finding on each
// new id, so the move neither drops an accepted exception nor pages again.
func TestCarryMovedFindingsFollowsSupersededResources(t *testing.T) {
	const legacy, a, aaaa = "proj/dns/z/www.example.com.", "proj/dns/z/A/www.example.com.", "proj/dns/z/AAAA/www.example.com."
	res := collect.Result{Superseded: []collect.TerminalAsset{{ID: legacy, AssetType: "dns_record", Region: "global", ReplacedBy: []string{a, aaaa}}}}
	moved := movedResources(res)
	require.Equal(t, map[string]string{a: legacy, aaaa: legacy}, moved)

	const check = "dns-subdomain-takeover"
	oldID := dbutil.DeterministicID(check, legacy)
	alerted := enrichcache.AlertState{FindingID: oldID, ScoreBand: "page", AlertedAt: time.Now()}
	alerts := &memAlerts{states: map[string]enrichcache.AlertState{oldID: alerted}}
	sup := &recordingCarrier{}
	found := []finding.Finding{
		{ID: dbutil.DeterministicID(check, a), CheckID: check, ResourceID: a},
		{ID: dbutil.DeterministicID(check, aaaa), CheckID: check, ResourceID: aaaa},
		{ID: "other", CheckID: check, ResourceID: "proj/dns/z/A/api.example.com."},
	}
	carryMovedFindings(context.Background(), sup, alerts, moved, found)
	require.Equal(t, [][2]string{{found[0].ID, oldID}, {found[1].ID, oldID}}, sup.calls)
	for _, f := range found[:2] {
		require.Equal(t, "page", alerts.states[f.ID].ScoreBand, "the re-keyed finding continues the old one's alert episode")
	}
	require.NotContains(t, alerts.states, "other")

	// A finding with its own episode keeps it.
	own := enrichcache.AlertState{FindingID: found[0].ID, ScoreBand: "high"}
	alerts.states[found[0].ID] = own
	carryMovedFindings(context.Background(), nil, alerts, moved, found[:1])
	require.Equal(t, own, alerts.states[found[0].ID])

	carryMovedFindings(context.Background(), nil, nil, nil, found) // nothing moved, nothing wired: no panic
}

// The sync worker sets the moved resources before the first finding chunk is
// recorded, each chunk carries them after it is stored, and the client wires
// the alert carrier: without any of the three a re-key drops suppressions and
// re-pages, and no behavioural test of the worker would notice.
func TestSyncWorkerCarriesMovedFindings(t *testing.T) {
	chunked, err := os.ReadFile("sync_findings.go")
	require.NoError(t, err)
	stored := strings.Index(string(chunked), "changes, err := rec.RecordObservedChanges(ctx, chunk, diff)")
	carry := strings.Index(string(chunked), "carryMovedFindings(ctx, carrier, r.alerts, r.moved, chunk)")
	require.Positive(t, stored)
	require.Greater(t, carry, stored)

	src, err := os.ReadFile("sync.go")
	require.NoError(t, err)
	set := strings.Index(string(src), "recorded.moved, recorded.alerts = movedResources(res), w.alerts")
	require.Positive(t, set)
	require.Less(t, set, strings.Index(string(src), "recorded.record(ctx, w.findings, w.suppressions, "))

	client, err := os.ReadFile("client.go")
	require.NoError(t, err)
	require.Contains(t, string(client), "alerts: alertCarrierFor(deps.EnrichCache)")
	require.Nil(t, alertCarrierFor(nil))
}
