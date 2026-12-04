package correlate

import (
	"errors"
	"fmt"
	"testing"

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
	w := &withdrawals{stale: map[string]bool{"db-private": false}}
	w.observe(InternetReachability{}, g, nil)
	require.True(t, w.stale["db-private"])
}
