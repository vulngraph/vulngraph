package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type idleFakeRepo struct {
	*fakeRepo
	idle, snapshots, images, balancers, stopped []IdleResource
	idleErr, snapErr, imageErr, lbErr, stopErr  error
	stale, unassessed                           int
	staleErr, unassessedErr                     error
	limit                                       int
	fresh                                       time.Duration
	// hw overrides the high-water mark per type; absent types use the base.
	hw map[string]time.Time
	// dns are the dns_points_to edges by destination.
	dns       map[string][]Edge
	dnsErr    error
	dnsReads  int
	recordErr error
}

func capped(rs []IdleResource, limit int) []IdleResource {
	if len(rs) > limit {
		return rs[:limit]
	}
	return rs
}

func (r *idleFakeRepo) IdleCandidates(_ context.Context, fresh time.Duration, limit int) ([]IdleResource, error) {
	r.limit, r.fresh = limit, fresh
	return capped(r.idle, limit), r.idleErr
}

func (r *idleFakeRepo) IdleSnapshots(_ context.Context, _, _ time.Duration, limit int) ([]IdleResource, error) {
	return capped(r.snapshots, limit), r.snapErr
}

func (r *idleFakeRepo) IdleImages(_ context.Context, _ time.Duration, limit int) ([]IdleResource, error) {
	return capped(r.images, limit), r.imageErr
}

func (r *idleFakeRepo) IdleLoadBalancers(_ context.Context, _ time.Duration, limit int) ([]IdleResource, error) {
	return capped(r.balancers, limit), r.lbErr
}

func (r *idleFakeRepo) IdleStoppedInstances(_ context.Context, _, _ time.Duration, limit int) ([]IdleResource, error) {
	return capped(r.stopped, limit), r.stopErr
}

func (r *idleFakeRepo) IdleStale(context.Context, time.Duration, time.Duration, time.Duration) (int, error) {
	return r.stale, r.staleErr
}

func (r *idleFakeRepo) IdleUnassessed(context.Context, time.Duration, time.Duration) (int, error) {
	return r.unassessed, r.unassessedErr
}

func (r *idleFakeRepo) DNSPointersTo(_ context.Context, ids []string, perTarget int) ([]Edge, error) {
	r.dnsReads++
	if r.dnsErr != nil {
		return nil, r.dnsErr
	}
	var out []Edge
	for _, id := range ids {
		out = append(out, capEdges(r.dns[id], perTarget)...)
	}
	return out, nil
}

func capEdges(es []Edge, n int) []Edge {
	if len(es) > n {
		return es[:n]
	}
	return es
}

func (r *idleFakeRepo) TypeHighWater(ctx context.Context, t string) (time.Time, error) {
	if at, ok := r.hw[t]; ok {
		return at, nil
	}
	return r.fakeRepo.TypeHighWater(ctx, t)
}

func (r *idleFakeRepo) ByIDs(ctx context.Context, ids []string) ([]Asset, error) {
	if r.recordErr != nil {
		for _, id := range ids {
			if strings.HasPrefix(id, "Z1/") {
				return nil, r.recordErr
			}
		}
	}
	return r.fakeRepo.ByIDs(ctx, ids)
}

func freshBase() *fakeRepo {
	base := newFakeRepo()
	base.highWater = time.Now().Add(-time.Hour)
	return base
}

// seen is an asset first seen long before any sweep, so a sweep covers it.
func seen(id, name string) Asset {
	return Asset{ID: id, Name: name, DiscoveredAt: longBeforeAnySweep, FirstDiscoveredAt: longBeforeAnySweep}
}

func TestIdleResources_HydratesNameOwnerAndEnvironment(t *testing.T) {
	base := freshBase()
	base.assets["vol-1"] = Asset{ID: "vol-1", Name: "scratch", Tags: map[string]string{"team": "payments", "env": "staging"}}
	base.assets["eip-1"] = seen("eip-1", "eip-1")
	repo := &idleFakeRepo{fakeRepo: base, stale: 2, unassessed: 3, idle: []IdleResource{
		{ID: "vol-1", Type: "ebs_volume", Reason: IdleUnattachedVolume, SizeGB: 100, SizeKnown: true, VolumeType: "gp3"},
		{ID: "eip-1", Type: "elastic_ip", Reason: IdleUnassociatedIP},
	}}

	got, err := NewService(repo).IdleResources(context.Background())
	require.NoError(t, err)
	require.False(t, got.Truncated)
	require.Empty(t, got.Unread)
	require.Equal(t, 2, got.Stale, "stale resources are counted, not listed")
	require.Equal(t, 3, got.Unassessed, "undecidable resources are counted, not listed")
	require.Equal(t, IdleCandidateLimit+1, repo.limit, "reads one past the limit to detect truncation")
	require.Equal(t, IdleFreshness, repo.fresh, "the freshness filter is applied in the read itself")
	require.Len(t, got.Resources, 2)

	vol := got.Resources[0]
	require.Equal(t, "scratch", vol.Name)
	require.True(t, vol.OwnerKnown)
	require.Equal(t, "payments", vol.Owner.Team)
	require.Equal(t, EnvStaging, vol.Environment.Env)
	require.True(t, vol.DNSKnown, "no DNS record can resolve to a volume: known, none")
	require.Empty(t, vol.DNS)

	eip := got.Resources[1]
	require.True(t, eip.OwnerKnown, "resolution ran and found no owner: known, unowned")
	require.True(t, eip.Owner.Unowned())
	require.Equal(t, EnvUnknown, eip.Environment.Env)
	require.True(t, eip.DNSKnown, "the link was read and found no record")
	require.Empty(t, eip.DNS)
}

func TestIdleResources_UncollectedTypesAreUnread(t *testing.T) {
	never := newFakeRepo() // no row of any type
	got, err := NewService(&idleFakeRepo{fakeRepo: never}).IdleResources(context.Background())
	require.NoError(t, err)
	require.Equal(t, IdleTypes, got.Unread, "no inventory of a type is unknown waste, not none")

	old := newFakeRepo()
	old.highWater = time.Now().Add(-3 * IdleFreshness)
	got, err = NewService(&idleFakeRepo{fakeRepo: old}).IdleResources(context.Background())
	require.NoError(t, err)
	require.Equal(t, IdleTypes, got.Unread, "a type not seen within the freshness window is not being collected")

	one := &idleFakeRepo{fakeRepo: freshBase(), hw: map[string]time.Time{"lb_target_group": {}}}
	got, err = NewService(one).IdleResources(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"lb_target_group"}, got.Unread, "a type a verdict depends on is reported on its own")
}

func idleOf(n int, prefix, typ, reason string) []IdleResource {
	out := make([]IdleResource, n)
	for i := range out {
		out[i] = IdleResource{ID: fmt.Sprintf("%s-%04d", prefix, i), Type: typ, Reason: reason}
	}
	return out
}

func TestIdleResources_ReportsTruncation(t *testing.T) {
	for name, tc := range map[string]struct {
		repo      *idleFakeRepo
		truncated bool
		perReason map[string]int
	}{
		"one shape over the limit": {
			repo:      &idleFakeRepo{idle: idleOf(IdleCandidateLimit+5, "eip", "elastic_ip", IdleUnassociatedIP)},
			truncated: true, perReason: map[string]int{IdleUnassociatedIP: IdleCandidateLimit},
		},
		"shapes together over the limit share it": {
			repo: &idleFakeRepo{
				snapshots: idleOf(300, "snap", "ebs_snapshot", IdleOrphanedSnapshot),
				balancers: idleOf(300, "lb", "load_balancer", IdleLoadBalancer),
			},
			truncated: true, perReason: map[string]int{IdleOrphanedSnapshot: 250, IdleLoadBalancer: 250},
		},
		"shapes together at the limit": {
			repo: &idleFakeRepo{
				images:  idleOf(200, "ami", "ami", IdleUnusedImage),
				stopped: idleOf(300, "i", "ec2_instance", IdleStoppedInstance),
			},
			perReason: map[string]int{IdleUnusedImage: 200, IdleStoppedInstance: 300},
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.repo.fakeRepo = freshBase()
			got, err := NewService(tc.repo).IdleResources(context.Background())
			require.NoError(t, err)
			require.Equal(t, tc.truncated, got.Truncated)
			counts := map[string]int{}
			for _, r := range got.Resources {
				counts[r.Reason]++
			}
			require.Equal(t, tc.perReason, counts)
		})
	}
}

func TestMergeIdle(t *testing.T) {
	a := idleOf(3, "a", "ebs_volume", IdleUnattachedVolume)
	b := idleOf(1, "b", "ami", IdleUnusedImage)
	ids := func(rs []IdleResource) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.ID)
		}
		return out
	}
	for name, tc := range map[string]struct {
		lists     [][]IdleResource
		limit     int
		want      []string
		truncated bool
	}{
		"empty":                    {lists: [][]IdleResource{nil, nil}, limit: 5},
		"interleaves, keeps order": {lists: [][]IdleResource{a, b}, limit: 5, want: []string{"a-0000", "b-0000", "a-0001", "a-0002"}},
		"exactly the limit":        {lists: [][]IdleResource{a, b}, limit: 4, want: []string{"a-0000", "b-0000", "a-0001", "a-0002"}},
		"over the limit":           {lists: [][]IdleResource{a, b}, limit: 2, want: []string{"a-0000", "b-0000"}, truncated: true},
		"over within one round":    {lists: [][]IdleResource{a, b}, limit: 1, want: []string{"a-0000"}, truncated: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, truncated := mergeIdle(tc.lists, tc.limit)
			require.Equal(t, tc.want, ids(got))
			require.Equal(t, tc.truncated, truncated)
		})
	}
}

func TestIdleResources_ErrorsAreNotEmptyReports(t *testing.T) {
	_, err := NewService(newFakeRepo()).IdleResources(context.Background())
	require.ErrorIs(t, err, ErrIdleUnsupported)

	boom := errors.New("clickhouse down")
	for name, set := range map[string]func(*idleFakeRepo){
		"volumes and addresses": func(r *idleFakeRepo) { r.idleErr = boom },
		"snapshots":             func(r *idleFakeRepo) { r.snapErr = boom },
		"images":                func(r *idleFakeRepo) { r.imageErr = boom },
		"load balancers":        func(r *idleFakeRepo) { r.lbErr = boom },
		"stopped instances":     func(r *idleFakeRepo) { r.stopErr = boom },
		"stale":                 func(r *idleFakeRepo) { r.staleErr = boom },
		"unassessed":            func(r *idleFakeRepo) { r.unassessedErr = boom },
		"hydration": func(r *idleFakeRepo) {
			r.byIDsErr = boom
			r.idle = []IdleResource{{ID: "x"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := &idleFakeRepo{fakeRepo: freshBase()}
			set(repo)
			_, err := NewService(repo).IdleResources(context.Background())
			require.ErrorIs(t, err, boom)
		})
	}
}

// dnsFixture is an idle address and balancer, a volume, and the records
// that resolve to the address.
func dnsFixture() *idleFakeRepo {
	base := freshBase()
	base.assets["eip-1"] = seen("eip-1", "eip-1")
	base.assets["lb-1"] = seen("lb-1", "lb-1")
	base.assets["vol-1"] = seen("vol-1", "vol-1")
	rec := seen("Z1/A/www.example.com", "www.example.com")
	rec.Metadata = map[string]string{"type": "A"}
	base.assets[rec.ID] = rec
	return &idleFakeRepo{
		fakeRepo: base,
		idle: []IdleResource{
			{ID: "vol-1", Type: "ebs_volume", Reason: IdleUnattachedVolume},
			{ID: "eip-1", Type: "elastic_ip", Reason: IdleUnassociatedIP},
		},
		balancers: []IdleResource{{ID: "lb-1", Type: "load_balancer", Reason: IdleLoadBalancer}},
		dns: map[string][]Edge{"eip-1": {{
			SrcID: rec.ID, SrcType: "dns_record", DstID: "eip-1", DstType: "elastic_ip", EdgeType: "dns_points_to",
			Properties: map[string]string{"matched_value": "203.0.113.10"},
		}}},
	}
}

func byID(rs []IdleResource) map[string]IdleResource {
	out := map[string]IdleResource{}
	for _, r := range rs {
		out[r.ID] = r
	}
	return out
}

func TestIdleResources_DNSLink(t *testing.T) {
	boom := errors.New("clickhouse down")
	for name, tc := range map[string]struct {
		set   func(*idleFakeRepo)
		known bool
		why   string
	}{
		"read":                 {known: true},
		"no DNS inventory":     {set: func(r *idleFakeRepo) { r.hw = map[string]time.Time{"dns_record": {}} }, why: DNSUnknownNoRecords},
		"stale DNS inventory":  {set: func(r *idleFakeRepo) { r.hw = map[string]time.Time{"dns_record": time.Now().Add(-3 * IdleFreshness)} }, why: DNSUnknownNoRecords},
		"no correlation sweep": {set: func(r *idleFakeRepo) { r.sweep = Sweep{} }, why: DNSUnknownNoSweep},
		"old correlation sweep": {set: func(r *idleFakeRepo) {
			r.sweep = Sweep{ViewVersion: time.Now().Add(-4 * IdleFreshness), CompletedAt: time.Now().Add(-3 * IdleFreshness)}
		}, why: DNSUnknownNoSweep},
		"sweep marker unreadable": {set: func(r *idleFakeRepo) { r.sweepErr = boom }, why: DNSUnknownNoSweep},
		"edge read fails":         {set: func(r *idleFakeRepo) { r.dnsErr = boom }, why: DNSUnknownReadFailed},
		"record read fails":       {set: func(r *idleFakeRepo) { r.recordErr = boom }, why: DNSUnknownReadFailed},
	} {
		t.Run(name, func(t *testing.T) {
			repo := dnsFixture()
			if tc.set != nil {
				tc.set(repo)
			}
			got, err := NewService(repo).IdleResources(context.Background())
			require.NoError(t, err, "a failed DNS link never fails the idle report")
			res := byID(got.Resources)

			require.True(t, res["vol-1"].DNSKnown, "nothing can resolve to a volume, whatever the DNS read")
			for _, id := range []string{"eip-1", "lb-1"} {
				require.Equal(t, tc.known, res[id].DNSKnown, id)
				require.Equal(t, tc.why, res[id].DNSUnknownWhy, id)
				if !tc.known {
					require.Empty(t, res[id].DNS, "%s: an unknown link lists nothing", id)
				}
			}
			if tc.known {
				require.Equal(t, []DNSPointer{{RecordID: "Z1/A/www.example.com", Name: "www.example.com", RecordType: "A", MatchedValue: "203.0.113.10"}}, res["eip-1"].DNS)
				require.Empty(t, res["lb-1"].DNS, "read, no record resolves to it")
			}
		})
	}
}

func TestIdleResources_DNSLinkNewAssetIsUnknown(t *testing.T) {
	repo := dnsFixture()
	fresh := repo.assets["eip-1"]
	fresh.DiscoveredAt, fresh.FirstDiscoveredAt = time.Now(), time.Now()
	repo.assets["eip-1"] = fresh
	got, err := NewService(repo).IdleResources(context.Background())
	require.NoError(t, err)
	res := byID(got.Resources)
	require.False(t, res["eip-1"].DNSKnown, "no sweep has correlated an asset first seen after it")
	require.Equal(t, DNSUnknownNewAsset, res["eip-1"].DNSUnknownWhy)
	require.True(t, res["lb-1"].DNSKnown)
}

func TestIdleResources_DNSLinkIsBounded(t *testing.T) {
	repo := dnsFixture()
	var many []Edge
	for i := range DNSPointersPerResource + 5 {
		many = append(many, Edge{SrcID: fmt.Sprintf("Z1/A/h%02d.example.com", i), DstID: "lb-1", EdgeType: "dns_points_to"})
	}
	repo.dns["lb-1"] = many
	got, err := NewService(repo).IdleResources(context.Background())
	require.NoError(t, err)
	lb := byID(got.Resources)["lb-1"]
	require.True(t, lb.DNSKnown)
	require.True(t, lb.DNSTruncated, "more records than the bound are marked, not dropped silently")
	require.Len(t, lb.DNS, DNSPointersPerResource)
	require.Equal(t, "Z1/A/h00.example.com", lb.DNS[0].RecordID, "records come in a stable order")
	require.Empty(t, lb.DNS[0].Name, "a record row not found keeps its id, with no name")
	require.Equal(t, 1, repo.dnsReads, "one read for every idle resource")
}

func TestIdleQueryShape(t *testing.T) {
	for name, q := range map[string]string{
		"idleCandidates":         idleCandidates,
		"idleStaleCount":         idleStaleCount,
		"idleSnapshotCandidates": idleSnapshotCandidates,
		"idleImageCandidates":    idleImageCandidates,
		"idleBalancerCandidates": idleBalancerCandidates,
		"idleStoppedCandidates":  idleStoppedCandidates,
		"idleUnassessedCount":    idleUnassessedCount,
	} {
		require.Contains(t, q, EphemeralLivenessCond, "%s: UI-facing asset read must apply inventoryReadCond", name)
		require.Contains(t, q, "declared_cloud_identity", name)
		require.NotContains(t, q, "FINAL", "%s: filtered read, argMax never FINAL", name)
		require.Contains(t, q, "last_seen_at", "%s: freshness is filtered in the query", name)
		require.Contains(t, q, "argMax(", "%s: the current row is the argMax one", name)
	}
	require.Contains(t, idleCandidates, "toUInt32OrZero(size_gb) DESC", "the cap keeps the largest, not the lowest ids")
	require.Contains(t, idleSnapshotCandidates, "toUInt32OrZero(size_gb) DESC")
	require.Contains(t, idleStoppedCandidates, "toUInt32OrZero(v.vol_size) DESC")
	for name, q := range map[string]string{"idleSnapshotCandidates": idleSnapshotCandidates, "idleImageCandidates": idleImageCandidates} {
		require.Contains(t, q, "(account_id, region) IN (", "%s: only where the joined type was read", name)
	}
	require.Contains(t, idleSnapshotIdle, "backs_ami = 'false'", "a snapshot whose AMI listing was not read is never orphaned")
	require.Contains(t, idleSnapshotVerdicts, "backup = 0", "a snapshot a backup service manages is not orphaned")
	require.Contains(t, idleSnapshotVerdicts, "'vol-ffffffff'", "a copied snapshot's source cannot be judged")

	require.Contains(t, dnsPointersTo, graphschema.EdgeFreshnessCond, "a graph_edges read applies the freshness filter")
	require.Contains(t, dnsPointersTo, "edge_type = 'dns_points_to'")
	require.Contains(t, dnsPointersTo, "LIMIT ? BY dst_id", "the read is bounded per resource")
	require.NotContains(t, dnsPointersTo, "FINAL")
}

// The idle reads bind their arguments by position, so every query's
// placeholder count must equal the arguments its caller passes.
func TestIdleQueryArgumentsMatchPlaceholders(t *testing.T) {
	for name, tc := range map[string]struct {
		q    string
		args int
	}{
		"idleSnapshotCandidates": {idleSnapshotCandidates, 5},
		"idleImageCandidates":    {idleImageCandidates, 4},
		"idleBalancerCandidates": {idleBalancerCandidates, 4},
		"idleStoppedCandidates":  {idleStoppedCandidates, 4},
		"idleStaleCount":         {idleStaleCount, len(idleStaleArgs(IdleFreshness, SnapshotOrphanAge, StoppedInstanceAge))},
		"idleUnassessedCount":    {idleUnassessedCount, len(idleUnassessedArgs(IdleFreshness, SnapshotOrphanAge))},
	} {
		require.Equal(t, tc.args, strings.Count(tc.q, "?"), name)
	}
}

// Stale and unassessed apply the listed items' own verdicts, so a count
// never means something looser than the list.
func TestIdleCountsUseTheListedRule(t *testing.T) {
	for _, pred := range []string{idleShape, idleSnapshotIdle, idleImageIdle, idleBalancerIdle, idleInstanceStopped} {
		require.Contains(t, idleStaleCount, pred)
	}
	for _, pred := range []string{idleSnapshotUnknown, idleImageUnknown, idleBalancerUnknown, idleInstanceUnknown} {
		require.Contains(t, idleUnassessedCount, pred)
	}
}

func TestParseSizeGB(t *testing.T) {
	for _, tc := range []struct {
		in    string
		n     int
		known bool
	}{
		{"100", 100, true},
		{"1", 1, true},
		{"0", 0, false},
		{"", 0, false},
		{"-3", 0, false},
		{"abc", 0, false},
	} {
		n, ok := parseSizeGB(tc.in)
		require.Equal(t, tc.n, n, tc.in)
		require.Equal(t, tc.known, ok, tc.in)
	}
}

func TestParseRFC3339(t *testing.T) {
	require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), parseRFC3339("2026-01-02T03:04:05Z"))
	for _, bad := range []string{"", "2026-01-02", "yesterday"} {
		require.True(t, parseRFC3339(bad).IsZero(), "%q is unknown, not a time", bad)
	}
}
