package correlate

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func withdrawalFixture() []asset.Asset {
	fn := func(id, public, grade string) asset.Asset {
		m := map[string]string{}
		if public != "" {
			m["public"] = public
		}
		if grade != "" {
			m["public_access"] = grade
		}
		return asset.Asset{ID: id, Type: "lambda_function", Metadata: m}
	}
	return []asset.Asset{
		fn("fn-withdrawn", "false", asset.PublicAccessNone),
		fn("fn-withdrawn-flag-kept", "true", asset.PublicAccessNone),
		fn("fn-still-public", "true", asset.PublicAccessConfirmed),
		fn("fn-downgraded", "true", asset.PublicAccessPossible),
		fn("fn-unread", "false", "unknown"),
		fn("fn-ungraded", "false", ""),
		fn("fn-never-exposed", "false", asset.PublicAccessNone),
	}
}

// Every asset but fn-never-exposed has a stored exposure edge. fn-gone has one
// too and is not in the view at all.
var withdrawalStale = []string{"fn-withdrawn", "fn-withdrawn-flag-kept", "fn-still-public", "fn-downgraded", "fn-unread", "fn-ungraded", "fn-gone"}

func TestFullSweepRetractsOnlyObservedWithdrawals(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(fmt.Sprintf("staged=%t", staged), func(t *testing.T) {
			w := &fakeWriter{stale: withdrawalStale}
			svc := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: withdrawalFixture()}}, w, []Rule{InternetReachability{}})
			if staged {
				svc = svc.WithStagedViews(DefaultStagedViewLimits())
			}
			_, err := svc.Correlate(t.Context())
			require.NoError(t, err)
			// An unread or missing grade, and an asset absent from the view, are
			// not observations: those edges age out as before.
			require.Equal(t, [][]string{{"fn-withdrawn", "fn-withdrawn-flag-kept"}}, w.retracted)
		})
	}
}

func TestPartialSweepNeverRetracts(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(fmt.Sprintf("staged=%t", staged), func(t *testing.T) {
			w := &fakeWriter{stale: withdrawalStale}
			svc := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: withdrawalFixture()}}, w, []Rule{InternetReachability{}})
			if staged {
				svc = svc.WithStagedViews(DefaultStagedViewLimits())
			}
			_, err := svc.PartialCorrelate(t.Context(), []string{"fn-withdrawn"})
			require.NoError(t, err)
			require.Empty(t, w.retracted)
		})
	}
}

func TestSweepPublishesWhenStoredExposureIsUnreadable(t *testing.T) {
	w := &fakeWriter{staleErr: errors.New("clickhouse down")}
	svc := NewService(fakeLoader{assets: withdrawalFixture()}, w, []Rule{InternetReachability{}})
	n, err := svc.Correlate(t.Context())
	require.NoError(t, err)
	require.Positive(t, n)
	require.Empty(t, w.retracted)
	_, err = svc.CorrelateForRefresh(t.Context())
	require.ErrorContains(t, err, "withdrawal lookup incomplete")
}

func TestMassWithdrawalIsLeftToAgeOut(t *testing.T) {
	var assets []asset.Asset
	var stale []string
	for i := range asset.ExposureRetractionLimit + 1 {
		id := fmt.Sprintf("fn-%d", i)
		assets = append(assets, asset.Asset{ID: id, Type: "lambda_function", Metadata: map[string]string{"public_access": asset.PublicAccessNone}})
		stale = append(stale, id)
	}
	w := &fakeWriter{stale: stale}
	_, err := NewService(fakeLoader{assets: assets}, w, []Rule{InternetReachability{}}).Correlate(t.Context())
	require.NoError(t, err)
	require.Empty(t, w.retracted)
}

func TestDemotedExposureIsRetracted(t *testing.T) {
	g := NewGraph([]asset.Asset{publicRDS("db-private", "false")})
	demoted := InternetReachability{}.Demotions(g)
	require.Len(t, demoted, 1, "fixture must be a demotion")
	w := beginWithdrawals()
	w.observe(t.Context(), &fakeWriter{stale: []string{"db-private"}}, InternetReachability{}, g)
	require.True(t, w.matched["db-private"])
}

type concurrentExposureLoader struct {
	stagedFakeLoader
	newEdge time.Time
}

func (l *concurrentExposureLoader) StageView(ctx context.Context, types []string, limits StagedViewLimits) (stagedView, error) {
	snapshot, err := l.stagedFakeLoader.StageView(ctx, types, limits)
	// A second writer publishes the public edge after private inventory was captured.
	l.newEdge = time.Now()
	return snapshot, err
}

type concurrentExposureWriter struct {
	fakeWriter
	loader *concurrentExposureLoader
}

func (w *concurrentExposureWriter) StaleExposureSources(_ context.Context, before time.Time, _ []string) ([]string, error) {
	if !w.loader.newEdge.IsZero() && w.loader.newEdge.Before(before) {
		return []string{"fn-withdrawn"}, nil
	}
	return nil, nil
}

func TestStagedWithdrawalsPreserveEdgePublishedAfterSnapshot(t *testing.T) {
	l := &concurrentExposureLoader{stagedFakeLoader: stagedFakeLoader{fakeLoader: fakeLoader{assets: withdrawalFixture()}}}
	w := &concurrentExposureWriter{loader: l}
	s := NewService(l, w, []Rule{InternetReachability{}}).WithStagedViews(DefaultStagedViewLimits())
	_, e := s.Correlate(t.Context())
	require.NoError(t, e)
	require.Empty(t, w.retracted)
}

type privateObservations struct {
	InternetReachability
	ids []string
}

func (p privateObservations) Withdrawals(Graph) iter.Seq[string] { return slices.Values(p.ids) }

type withdrawalProbeStore struct {
	fakeWriter
	calls  int
	failOn int
}

func (s *withdrawalProbeStore) StaleExposureSources(ctx context.Context, before time.Time, ids []string) ([]string, error) {
	s.calls++
	if len(ids) > asset.ExposureLookupRows {
		return nil, fmt.Errorf("oversized test probe: %d IDs", len(ids))
	}
	if s.calls == s.failOn {
		return nil, errors.New("failed after a successful probe")
	}
	return s.fakeWriter.StaleExposureSources(ctx, before, ids)
}

func TestWithdrawalPagesAreBoundedAndFailClosed(t *testing.T) {
	ids := make([]string, 2*asset.ExposureLookupRows+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("private-%d", i)
	}
	for _, failOn := range []int{0, 2} {
		store := &withdrawalProbeStore{fakeWriter: fakeWriter{stale: []string{ids[0], ids[len(ids)-1]}}, failOn: failOn}
		w := beginWithdrawals()
		w.observe(t.Context(), store, privateObservations{ids: ids}, Graph{})
		w.retract(t.Context(), store)
		if failOn == 0 {
			require.Equal(t, 3, store.calls)
			require.Len(t, store.retracted, 1)
			require.ElementsMatch(t, []string{ids[0], ids[len(ids)-1]}, store.retracted[0])
		} else {
			require.Equal(t, 2, store.calls)
			require.Empty(t, store.retracted)
		}
	}
}

func TestWithdrawalsRefuseOversizedInputOrRetainedMatches(t *testing.T) {
	wide := strings.Repeat("x", asset.ExposureLookupBytes/2)
	for _, ids := range [][]string{{wide + wide + "1"}, {wide + "1", wide + "2"}} {
		store := &withdrawalProbeStore{fakeWriter: fakeWriter{stale: ids}}
		w := beginWithdrawals()
		w.observe(t.Context(), store, privateObservations{ids: ids}, Graph{})
		w.retract(t.Context(), store)
		require.True(t, w.refused)
		require.Empty(t, store.retracted)
		require.LessOrEqual(t, w.matchedBytes, asset.ExposureLookupBytes)
	}
}

func TestGCPDenyRetractsOnlyCompleteAffectedNetwork(t *testing.T) {
	allow := worldFW("ssh", "200", "0.0.0.0/0", "tcp:22", "")
	deny := worldFW("deny", "100", "0.0.0.0/0", "", "tcp:22")
	const nic = `[{"network_project":"proj","network":"default","private_ipv4":"10.0.0.2","public_ipv4":"203.0.113.4"}]`
	vm := publicGCE("network_interfaces", nic, "firewall_rules_complete", "true")
	for _, test := range []struct {
		name, nics, complete string
		rules                []asset.Asset
		withdraw             bool
	}{
		{"initial", nic, "true", []asset.Asset{allow}, false},
		{"matching deny", nic, "true", []asset.Asset{allow, deny}, true},
		{"other port still open", nic, "true", []asset.Asset{allow, deny, worldFW("https", "200", "0.0.0.0/0", "tcp:443", "")}, false},
		{"missing rules", nic, "false", []asset.Asset{allow, deny}, false},
		{"unread interface", strings.Replace(nic, `"network":"default"`, `"network":"default","unknown":true`, 1), "true", []asset.Asset{allow, deny}, false},
		{"shared network", strings.Replace(nic, `"proj"`, `"host-project"`, 1), "true", []asset.Asset{allow, deny}, false},
		{"legacy network owner", strings.Replace(nic, `"network_project":"proj",`, "", 1), "true", []asset.Asset{allow, deny}, false},
		{"empty read", nic, "true", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			other := publicGCE("network_interfaces", strings.Replace(nic, "default", "other", 1), "firewall_rules_complete", "true")
			other.ID = "other-vm"
			otherAllow := worldFW("other-ssh", "200", "0.0.0.0/0", "tcp:22", "", "network", "other")
			vm.Metadata["network_interfaces"] = test.nics
			vm.Metadata["firewall_rules_complete"] = test.complete
			w := &fakeWriter{stale: []string{vm.ID, other.ID}}
			svc := NewService(fakeLoader{assets: append([]asset.Asset{vm, other, otherAllow}, test.rules...)}, w, []Rule{InternetReachability{}})
			_, err := svc.Correlate(t.Context())
			require.NoError(t, err)
			if test.withdraw {
				require.Equal(t, [][]string{{vm.ID}}, w.retracted)
			} else {
				require.Empty(t, w.retracted)
			}
		})
	}
}
