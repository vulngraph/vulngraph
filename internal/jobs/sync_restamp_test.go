package jobs

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/compliance"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/loadset/loadsettest"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// stampedInventory is the `assets` table as the deletion decision reads it: one
// row per id with the last_seen its last write left. It is the asset repo the
// sync writes through and the population forget counts, so a write that is
// left out is visible to the decision exactly as it is in ClickHouse.
type stampedInventory struct {
	asset.Repo
	rows   map[string]asset.Asset
	writes int
}

func (s *stampedInventory) UpsertAssets(_ context.Context, assets []asset.Asset) error {
	s.writes++
	for _, a := range assets {
		s.rows[a.ID] = a
	}
	return nil
}
func (*stampedInventory) UpsertEdges(context.Context, []asset.Edge) error { return nil }

// CountAssetsWrittenSince answers the restamp probe from the rows it holds.
func (s *stampedInventory) CountAssetsWrittenSince(_ context.Context, ids []string, _ time.Time) (int, error) {
	n := 0
	for _, id := range ids {
		if _, ok := s.rows[id]; ok {
			n++
		}
	}
	return n, nil
}
func (*stampedInventory) ByIDs(context.Context, []string) ([]asset.Asset, error) {
	return nil, nil
}

func (s *stampedInventory) ScopeStaleness(_ context.Context, connectorID string, _ []string, absentBefore, confirmedBefore time.Time) ([]forget.StoredCount, error) {
	byScope := map[[2]string]forget.StoredCount{}
	for _, a := range s.rows {
		if a.Metadata["prov_connector_id"] != connectorID {
			continue
		}
		c := byScope[[2]string{a.Region, a.Type}]
		c.Region, c.Type = a.Region, a.Type
		c.Stored++
		if a.LastSeen.Before(absentBefore) {
			c.Absent++
		}
		if a.LastSeen.Before(confirmedBefore) {
			c.Confirmed++
		}
		byScope[[2]string{a.Region, a.Type}] = c
	}
	out := make([]forget.StoredCount, 0, len(byScope))
	for _, c := range byScope {
		out = append(out, c)
	}
	return out, nil
}

func (s *stampedInventory) ScopeCandidateIDs(_ context.Context, connectorID, assetType, _ string, confirmedBefore time.Time, _ int) ([]forget.Candidate, error) {
	var out []forget.Candidate
	for _, a := range s.rows {
		if a.Metadata["prov_connector_id"] == connectorID && a.Type == assetType && a.LastSeen.Before(confirmedBefore) {
			out = append(out, forget.Candidate{ID: a.ID, LastSeen: a.LastSeen})
		}
	}
	return out, nil
}

// decisionLog is forget's store: a scope that has long been complete, and
// everything an evaluation recorded.
type decisionLog struct {
	records    []forget.Record
	tombstones []forget.Tombstone
}

func (d *decisionLog) ScopeStates(context.Context, string) (map[forget.ScopeKey]forget.ScopeState, error) {
	long := time.Now().Add(-48 * time.Hour)
	return map[forget.ScopeKey]forget.ScopeState{
		{Scope: restampScope, AssetType: "security_group"}: {LastCompleteAt: long, PrevCompleteAt: long},
	}, nil
}
func (d *decisionLog) SaveRecords(_ context.Context, _ string, recs []forget.Record) error {
	d.records = append(d.records, recs...)
	return nil
}
func (d *decisionLog) SaveTombstones(_ context.Context, _ string, ts []forget.Tombstone) (int, error) {
	d.tombstones = append(d.tombstones, ts...)
	return len(ts), nil
}

type healthyEdges struct{}

func (healthyEdges) EdgeSyncHealth() (bool, []string) { return true, nil }

const (
	restampConnector = "c1"
	restampScope     = "us-east-1/ec2:security-groups"
)

// restampSync is the part of SyncWorker.Work the deletion decision depends on:
// the inventory write under the connector's load-set key, then evaluateForget
// with what that write reported. Forget runs in ENFORCE mode with the type
// allow-listed, so a wrong count here is a tombstone.
type restampSync struct {
	t         *testing.T
	inventory *stampedInventory
	marker    *loadsettest.Repo
	assets    *asset.Service
	forget    *forget.Service
	log       *decisionLog
}

func newRestampSync(t *testing.T) *restampSync {
	t.Helper()
	h := &restampSync{t: t, inventory: &stampedInventory{rows: map[string]asset.Asset{}},
		marker: loadsettest.NewRepo(), log: &decisionLog{}}
	h.assets = asset.NewService(h.inventory).WithLoadSetMarker(loadset.NewService(h.marker))
	h.forget = forget.NewService(forget.ModeEnforce, map[string]bool{"security_group": true},
		h.inventory, h.log, healthyEdges{}, nil)
	return h
}

func (h *restampSync) collected(ids []string) collect.Result {
	var res collect.Result
	for _, id := range ids {
		res.Assets = append(res.Assets, asset.Asset{ID: id, Name: id, Type: "security_group",
			Provider: asset.ProviderAWS, Region: "us-east-1", AccountID: "1"})
	}
	stampProvenance(res.Assets, connector.Connector{ID: restampConnector, Type: connector.TypeAWS})
	res.MarkComplete(restampScope, []string{"security_group"}, len(ids))
	return res
}

// sweep runs one sync of ids and returns whether its write was made, with the
// decision records that sweep produced.
func (h *restampSync) sweep(ids []string) (bool, []forget.Record) {
	h.t.Helper()
	ctx := context.Background()
	start := time.Now()
	res := h.collected(ids)
	before := len(h.log.records)
	stamped, err := h.assets.IngestStamped(connectorLoadSet(ctx, restampConnector), restampLastSeen(res.Assets, time.Now()), res.Edges)
	require.NoError(h.t, err)
	evaluateForget(ctx, h.forget, nil, restampConnector, res, start, stamped)
	return stamped, h.log.records[before:]
}

// elapse lets d pass: every stored stamp and the marker's times move d back.
func (h *restampSync) elapse(d time.Duration) {
	for id, a := range h.inventory.rows {
		a.LastSeen = a.LastSeen.Add(-d)
		h.inventory.rows[id] = a
	}
	h.marker.Age("connector:"+restampConnector, d)
}

func securityGroups(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("sg-%02d", i)
	}
	return ids
}

// The one that matters. A sync whose rows are unchanged leaves its write out,
// so its live assets keep an older last_seen. The deletion decision reads
// "last_seen older than this sweep" as absence: evaluated on such a sweep it
// would count every live asset absent, and past the confirm window it would
// tombstone them.
func TestLeftOutRestampNeverReadsLiveAssetsAsAbsent(t *testing.T) {
	h := newRestampSync(t)
	live := securityGroups(12)

	stamped, recs := h.sweep(live)
	require.True(t, stamped)
	require.Len(t, recs, 1)
	require.Equal(t, 12, recs[0].Stored)
	require.Zero(t, recs[0].Absent)

	// Every later sweep of the same live set, however long the write is left
	// out and whatever the gap before it.
	for _, gap := range []time.Duration{3 * time.Hour, 2 * time.Hour, 59 * time.Minute, time.Hour, 5 * time.Hour, 12 * time.Hour} {
		h.elapse(gap)
		wrote := h.inventory.writes
		stamped, recs := h.sweep(live)
		assert.Equal(t, stamped, h.inventory.writes > wrote, "stamped must say whether the rows were written")
		for _, r := range recs {
			assert.Zero(t, r.Absent, "after %s: a live asset counted absent (stamped=%v)", gap, stamped)
			assert.Zero(t, r.Confirmed, "after %s: a live asset confirmed absent (stamped=%v)", gap, stamped)
		}
		if !stamped {
			assert.Empty(t, recs, "a sweep that wrote no observations is not evaluated")
		}
	}
	assert.Empty(t, h.log.tombstones)
	assert.Less(t, h.inventory.writes, 7, "the test must have left some writes out")

	// What the gate holds back: the same evaluation, run on a sweep that left
	// its write out, reads the whole live scope as absent.
	h.elapse(3 * time.Hour)
	stamped, _ = h.sweep(live)
	require.False(t, stamped)
	_, err := h.forget.Evaluate(context.Background(), forget.Sweep{ConnectorID: restampConnector, At: time.Now(),
		Scope: []forget.ScopeEnumeration{{Scope: restampScope, Types: []string{"security_group"}, Count: len(live)}}})
	require.NoError(t, err)
	ungated := h.log.records[len(h.log.records)-1]
	assert.Equal(t, 12, ungated.Absent, "an ungated evaluation counts every live asset absent")
	assert.Zero(t, ungated.Confirmed, "and even then none is confirmed: the stamps are younger than StampLag")
	assert.Empty(t, h.log.tombstones)
}

// The other half. An asset a left-out sweep saw alive still carries the stamp
// of the write before it. The sweep that first misses it does write (the set
// changed) and is evaluated, and that old stamp must not read as hours of
// absence: one missing observation is not a confirmed deletion.
func TestAssetSeenByALeftOutSweepIsNotConfirmedWhenItFirstGoesMissing(t *testing.T) {
	h := newRestampSync(t)
	live := securityGroups(12)
	stamped, _ := h.sweep(live)
	require.True(t, stamped)

	h.elapse(asset.RestampWriteInterval - 30*time.Minute)
	stamped, _ = h.sweep(live)
	require.False(t, stamped, "seen alive, not re-stamped")

	h.elapse(20 * time.Minute)
	stamped, recs := h.sweep(live[1:])
	require.True(t, stamped, "a changed set is always written")
	require.Len(t, recs, 1)
	assert.Equal(t, 1, recs[0].Absent, "it is absent from this sweep")
	assert.Zero(t, recs[0].Confirmed, "but was seen alive twenty minutes ago")
	assert.Zero(t, recs[0].Forgettable)
	assert.Empty(t, h.log.tombstones)

	// It stays gone. Confirmation comes once the absence itself is old enough,
	// at the next sweep that writes.
	h.elapse(forget.ConfirmWindow + time.Hour)
	stamped, _ = h.sweep(live[1:])
	require.False(t, stamped)
	assert.Empty(t, h.log.tombstones)

	h.elapse(asset.RestampWriteInterval)
	stamped, recs = h.sweep(live[1:])
	require.True(t, stamped)
	require.Len(t, recs, 1)
	assert.Equal(t, 1, recs[0].Confirmed)
	require.Len(t, h.log.tombstones, 1)
	assert.Equal(t, live[0], h.log.tombstones[0].AssetID)
}

func intervalHours(t *testing.T, cond string) time.Duration {
	t.Helper()
	m := regexp.MustCompile(`INTERVAL (\d+) HOUR`).FindStringSubmatch(cond)
	require.Len(t, m, 2, "no hour interval in %q", cond)
	n, err := strconv.Atoi(m[1])
	require.NoError(t, err)
	return time.Duration(n) * time.Hour
}

// Leaving a write out trades stamp age for writes. This pins the trade against
// every reader of those stamps that has a window: change one side and the
// other has to be looked at again.
func TestRestampWriteIntervalFitsEveryStampReader(t *testing.T) {
	// A sweep under the interval leaves the write out and the next one may be a
	// full backoff away, so that is how old a live row's stamps can get.
	oldest := asset.RestampWriteInterval + backoffCeiling

	assert.Less(t, oldest, intervalHours(t, graphschema.EdgeFreshnessCond), "edges would drop out of every traversal")
	assert.Less(t, oldest, intervalHours(t, asset.EphemeralLivenessCond), "live pods would read as gone")
	assert.Less(t, oldest, loadset.RestampWindow, "the write after a left-out one would stop counting as a restamp")
	assert.Less(t, oldest, ciem.AWSOrganizationMaxAge,
		"stored organization evidence keeps its observed_at across a left-out write and would expire")
	assert.Equal(t, backoffCeiling, codefix.SyncBackoffCeiling, "codefix mirrors the ceiling it cannot import")
	assert.GreaterOrEqual(t, codefix.MaxRepoAge(0), oldest,
		"a stable GitHub repo's last_seen is that old: codefix would call a healthy repo stale and refuse every pull request")
	assert.Less(t, codefix.MaxRepoAge(codefix.DefaultSyncInterval), intervalHours(t, graphschema.EdgeFreshnessCond),
		"a repo the graph already treats as gone must not read as fresh")
	assert.GreaterOrEqual(t, compliance.SweepAllowance, oldest,
		"compliance would drop a live asset a complete sync left unwritten as one that sync did not see")
	assert.Equal(t, compliance.SweepAllowance, dnsHolderAllowance,
		"a DNS target's holder is live on the same evidence compliance reads")
	assert.GreaterOrEqual(t, forget.StampLag, asset.RestampWriteInterval,
		"forget must allow for the oldest stamp a live asset can carry when it first goes missing")
}

// A connector that never changes, synced on the real backoff ladder: however
// the sweeps fall, no stamp gets older than the interval plus one backoff, and
// so no live edge leaves its freshness window.
func TestEdgesStayFreshAcrossTheSyncBackoff(t *testing.T) {
	freshness := intervalHours(t, graphschema.EdgeFreshnessCond)
	edges := []asset.Edge{{SrcID: "i-1", SrcType: "ec2_instance", DstID: "r-1", DstType: "iam_role", EdgeType: "assumes"}}
	collected := []asset.Asset{{ID: "i-1", Type: "ec2_instance"}, {ID: "r-1", Type: "iam_role"}}

	for _, base := range []time.Duration{10 * time.Minute, 30 * time.Minute, 2 * time.Hour, 5 * time.Hour, 7 * time.Hour, 24 * time.Hour} {
		marker := loadsettest.NewRepo()
		assets := asset.NewService(writeOnlyAssetRepo{}).WithLoadSetMarker(loadset.NewService(marker))
		ctx := connectorLoadSet(context.Background(), "c1")

		var sinceWrite, oldest time.Duration
		leftOut := 0
		for streak := 0; streak < 40; streak++ {
			stamped, err := assets.IngestStamped(ctx, restampLastSeen(collected, time.Now()), edges)
			require.NoError(t, err)
			if stamped {
				sinceWrite = 0
			} else {
				leftOut++
			}
			gap := backoffInterval(streak, base)
			marker.Age("connector:c1", gap)
			sinceWrite += gap
			oldest = max(oldest, sinceWrite)
		}
		assert.Less(t, oldest, freshness, "base %s: an edge went stale", base)
		assert.Less(t, oldest, asset.RestampWriteInterval+backoffCeiling, "base %s", base)
		if base < asset.RestampWriteInterval/2 {
			assert.Positive(t, leftOut, "base %s: the ladder must have left writes out for this to mean anything", base)
		}
		if base >= asset.RestampWriteInterval {
			assert.Zero(t, leftOut, "base %s: a sweep at or past the interval always writes", base)
		}
	}
}
