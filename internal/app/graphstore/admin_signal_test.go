package graphstore

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

var (
	adminKnown    = map[string]string{asset.MetaAdminKnown: "true", asset.MetaIsAdmin: "true"}
	notAdminKnown = map[string]string{asset.MetaAdminKnown: "true", asset.MetaIsAdmin: "false"}
	adminUnknown  = map[string]string{asset.MetaAdminKnown: "false"}
	// staleAdmin is an is_admin left beside an unknown stamp: never an admin row.
	staleAdmin = map[string]string{asset.MetaAdminKnown: "false", asset.MetaIsAdmin: "true"}
	// adminUnlessSCP: admin policies, only the unread SCPs keep it unknown.
	adminUnlessSCP = map[string]string{asset.MetaAdminKnown: "false", asset.MetaAdminUnlessSCP: "true"}
	// staleUnlessSCP is an admin_unless_scp left beside a known stamp: never loaded.
	staleUnlessSCP = map[string]string{asset.MetaAdminKnown: "true", asset.MetaIsAdmin: "false", asset.MetaAdminUnlessSCP: "true"}
)

func adminRole(id string, meta map[string]string) asset.Asset {
	return asset.Asset{ID: id, Name: id, Type: "iam_role", Provider: "aws", AccountID: "111", RiskScore: 10, Metadata: meta}
}

// The IamRole admin columns load is_admin = 1 only beside admin_known = 1, so
// a principal whose signal is unknown can never be counted as an admin.
func TestIamRoleAdminColumns(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		meta                    map[string]string
		admin, known, unlessSCP int32
	}{
		{"known admin", adminKnown, 1, 1, 0},
		{"known not admin", notAdminKnown, 0, 1, 0},
		{"stamped unknown", adminUnknown, 0, 0, 0},
		{"stale is_admin under an unknown stamp", staleAdmin, 0, 0, 0},
		{"never stamped", nil, 0, 0, 0},
		{"admin unless the unread SCPs", adminUnlessSCP, 0, 0, 1},
		{"stale admin_unless_scp under a known stamp", staleUnlessSCP, 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := buildNodeRows([]asset.Asset{adminRole("r", tc.meta)}, nil, nil, true)[NodeIamRole]
			require.Len(t, rows, 1)
			require.Equal(t, tc.admin, rows[0]["is_admin"])
			require.Equal(t, tc.known, rows[0]["admin_known"])
			require.Equal(t, tc.unlessSCP, rows[0]["admin_unless_scp"])
		})
	}
}

// The admin signal is Topo: it is a stamp on the asset row with no in-place
// writer in the graph (applySignals and refreshScores never touch it), so a
// change must move the topology half — and only it — or the gate would serve
// a stale admin flag until some unrelated topology change.
func TestLoadDigest_AdminSignalIsTopo(t *testing.T) {
	assets, edges, sigs := digestFixture()
	base := mustDigest(t, assets, edges, sigs)
	for _, meta := range []map[string]string{adminKnown, notAdminKnown, adminUnknown, adminUnlessSCP} {
		a := append([]asset.Asset(nil), assets...)
		for i := range a {
			if a[i].ID == "role-1" {
				a[i].Metadata = meta
			}
		}
		got := mustDigest(t, a, edges, sigs)
		if meta[asset.MetaAdminKnown] != "true" && meta[asset.MetaAdminUnlessSCP] != "true" {
			require.Equal(t, base, got, "an unknown stamp loads the same columns as no stamp")
			continue
		}
		require.NotEqual(t, base.Topo, got.Topo, "an admin signal change must move the topology half")
		require.Equal(t, base.Scores, got.Scores)
		require.Equal(t, base.Signals, got.Signals)
	}
}

// An admin flip with nothing else changed takes the full rebuild path and
// serves the new value; the gate does not keep the old one.
func TestSyncFromSources_AdminFlipRebuilds(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	require.Equal(t, syncPathNoop, svc.LastSyncPath())
	require.Empty(t, adminIDs(t, svc))

	flipped := append([]asset.Asset(nil), assets...)
	for i := range flipped {
		if flipped[i].ID == "role-1" {
			flipped[i].Metadata = adminKnown
		}
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{flipped}, stubEdges{edges}, stubSignals{sigs}))
	require.Equal(t, syncPathFull, svc.LastSyncPath())
	require.Equal(t, []string{"role-1"}, adminIDs(t, svc))
}

func adminIDs(t *testing.T, svc *Service) []string {
	t.Helper()
	var ids []string
	require.NoError(t, svc.withCypher(t.Context(), func(q GraphQuerier) error {
		rows, err := querierRows(q, "MATCH (r:IamRole) WHERE r.admin_known = 1 AND r.is_admin = 1 RETURN r.id")
		for _, row := range rows {
			ids = append(ids, strVal(row[0]))
		}
		return err
	}))
	sort.Strings(ids)
	return ids
}

// escalationFixture: dev escalates straight to admin, and again through hop;
// ci reaches it through
// hop; x1 → x2 → admin is two steps from x1 and three from far; ops reaches
// only a role whose stamp is unknown; boss is admin already.
func escalationFixture(t *testing.T) *Service {
	t.Helper()
	assets := []asset.Asset{
		adminRole("admin", adminKnown), adminRole("boss", adminKnown), adminRole("stale", staleAdmin),
		adminRole("dev", notAdminKnown), adminRole("ci", adminUnknown), adminRole("hop", notAdminKnown),
		adminRole("ops", notAdminKnown), adminRole("far", notAdminKnown), adminRole("x1", nil), adminRole("x2", nil),
	}
	edge := func(src, typ, dst string) asset.Edge {
		return asset.Edge{SrcID: src, SrcType: "iam_role", DstID: dst, DstType: "iam_role", EdgeType: typ}
	}
	edges := stubEdges{[]asset.Edge{
		edge("dev", "can_escalate_to", "admin"), edge("dev", "can_assume", "hop"),
		edge("ci", "can_assume", "hop"), edge("hop", "can_escalate_to", "admin"),
		edge("far", "can_assume", "x1"), edge("x1", "can_assume", "x2"), edge("x2", "can_escalate_to", "admin"),
		edge("ops", "can_escalate_to", "stale"),
		edge("boss", "can_assume", "admin"),
	}}
	return syncCatalogueFixture(t, assets, edges, nil)
}

// roles_escalating_to_admin returns the principals one or two escalation or
// trust steps from a known admin, never one whose only target has an unknown
// stamp, and never one that is admin already.
func TestNamedQuery_RolesEscalatingToAdmin(t *testing.T) {
	ids := runNamedQueryIDs(t, escalationFixture(t), "roles_escalating_to_admin")
	for _, want := range []string{"admin", "dev", "ci", "hop", "x1", "x2"} {
		require.True(t, ids[want], "missing %s in %v", want, ids)
	}
	for _, not := range []string{"far", "ops", "stale", "boss"} {
		require.False(t, ids[not], "%s must not be returned: %v", not, ids)
	}

	// One path per identity: dev's two paths to admin are one row.
	var query string
	for _, nq := range NamedQueries {
		if nq.Name == "roles_escalating_to_admin" {
			query = nq.Query
		}
	}
	require.NoError(t, escalationFixture(t).withCypher(t.Context(), func(q GraphQuerier) error {
		rows, err := querierRows(q, query)
		require.Len(t, rows, 5, "dev, ci, hop, x1 and x2, once each")
		return err
	}))
}

// The catalogue question answers the one-step form of the same rule.
func TestCatalogue_RolesEscalatingToAdmin(t *testing.T) {
	got := catalogueNodeTuples(t, escalationFixture(t), "roles-escalating-to-admin")
	sort.Strings(got)
	require.Equal(t, []string{"dev admin", "hop admin", "x2 admin"}, got)
}

// The explore service's unconfirmed-admin count runs on the engine and counts
// only principals stamped admin_unless_scp beside an unknown verdict, by type:
// a known admin, an unknown one and a stale flag under a known stamp are not
// counted, and none of them is an admin row.
func TestAdminUnconfirmedCount_OnTheEngine(t *testing.T) {
	user := adminRole("u", adminUnlessSCP)
	user.Type = "iam_user"
	assets := []asset.Asset{
		adminRole("a", adminUnlessSCP), adminRole("b", adminUnlessSCP), user,
		adminRole("known", adminKnown), adminRole("unknown", adminUnknown), adminRole("stale", staleUnlessSCP),
	}
	svc := syncCatalogueFixture(t, assets, stubEdges{}, nil)
	counts := map[string]int64{}
	require.NoError(t, svc.withCypher(t.Context(), func(q GraphQuerier) error {
		rows, err := querierRows(q, explore.AdminUnconfirmedCountQuery)
		for _, row := range rows {
			n, ok := row[1].(int64)
			require.True(t, ok, "count is an integer: %T", row[1])
			counts[strVal(row[0])] = n
		}
		return err
	}))
	require.Equal(t, map[string]int64{"iam_role": 2, "iam_user": 1}, counts)
	require.Equal(t, []string{"known"}, adminIDs(t, svc), "admin unless SCP is never an admin row")
}

// Through the explore service on the real engine: both types are counted. A
// one-row cap cuts the second type and is marked truncated, which the
// service must read as unknown rather than as a smaller count.
func TestUnconfirmedAdmins_OnTheEngine(t *testing.T) {
	user := adminRole("u", adminUnlessSCP)
	user.Type = "iam_user"
	svc := syncCatalogueFixture(t, []asset.Asset{adminRole("a", adminUnlessSCP), adminRole("b", adminUnlessSCP), user}, stubEdges{}, nil)
	require.Equal(t, explore.AdminUnconfirmed{Known: true, Roles: 2, Users: 1}, explore.UnconfirmedAdmins(t.Context(), svc))

	cut, err := svc.RunCypher(t.Context(), explore.AdminUnconfirmedCountQuery, 1, 1)
	require.NoError(t, err)
	require.True(t, cut.Truncated, "a one-row cap cuts the two-type count")
}
