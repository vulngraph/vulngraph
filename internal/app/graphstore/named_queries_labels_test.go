package graphstore

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func namedQuery(t *testing.T, name string) NamedQuery {
	t.Helper()
	for _, q := range NamedQueries {
		if q.Name == name {
			return q
		}
	}
	t.Fatalf("no named query %q", name)
	return NamedQuery{}
}

func catalogueExample(t *testing.T, id string) graphschema.Example {
	t.Helper()
	for _, ex := range graphschema.CypherExamples() {
		if ex.ID == id {
			return ex
		}
	}
	t.Fatalf("no catalogue example %q", id)
	return graphschema.Example{}
}

// The named high-risk-roles query used 80 while the catalogue's used the page
// band, 81: one question, two answers. Both use the band's floor.
func TestHighRiskRolesUsesThePageBand(t *testing.T) {
	floor := ">= " + strconv.Itoa(graphschema.ScoreBandMins["page"])
	require.Contains(t, namedQuery(t, "high_risk_roles").Query, "r.score "+floor)
	require.Contains(t, namedQuery(t, "high_risk_roles").Description, floor)
	require.Contains(t, catalogueExample(t, "high-risk-roles").Cypher, "r.score "+floor)
}

// full_blast_radius_3hop's Cypher documents a Go walk. It once ended every hop
// on :Asset, so it could not follow ExecutesAs or HasRole, whose destination
// is an IamRole: it now names the walk's outbound rels, endpoints unlabelled.
func TestFullBlastRadiusDocMatchesTheWalk(t *testing.T) {
	q := namedQuery(t, "full_blast_radius_3hop")
	require.Contains(t, q.Query, "(seed {id: $id})-[:"+strings.Join(blastWalkOutboundRels, "|")+"*1..3]->(reached)")
	for _, rel := range blastWalkInboundRels {
		require.Contains(t, q.Description, rel, "an inbound-walked rel the path pattern cannot show is named")
	}
}

// score is the graph risk score, propagated over the graph: a description
// that names a score threshold or ranking says so, or a reader takes it for
// the worst finding's score.
func TestScoreDescriptionsSayGraphRisk(t *testing.T) {
	for _, q := range NamedQueries {
		d := strings.ToLower(q.Description)
		if strings.Contains(d, "score") || strings.Contains(d, "highest risk") || strings.Contains(d, "highest-risk") {
			require.Contains(t, q.Description, graphRiskNote, q.Name)
		}
	}
	for _, ex := range graphschema.CypherExamples() {
		if strings.Contains(strings.ToLower(ex.Description), "score") {
			require.Contains(t, ex.Description, "graph risk score", ex.ID)
		}
	}
}

// blast_radius_deep is ranked by how many nodes each entry reaches; it once
// computed the count and returned only the node. Each row names its node.
func TestBlastRadiusDeepReturnsTheReachCount(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets := []asset.Asset{
		{ID: "i-1", Name: "web", Type: "ec2_instance", Provider: "aws"},
		{ID: "role-1", Name: "web-role", Type: "iam_role", Provider: "aws"},
		{ID: "role-2", Name: "admin", Type: "iam_role", Provider: "aws"},
	}
	edges := []asset.Edge{
		pathEdge("i-1", "ec2_instance", "internet", "internet", "exposed_to_internet"),
		pathEdge("i-1", "ec2_instance", "role-1", "iam_role", "has_role"),
		pathEdge("role-1", "iam_role", "role-2", "iam_role", "can_assume"),
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))
	res, err := svc.RunNamedQuery(ctx, "blast_radius_deep", nil)
	require.NoError(t, err)
	require.Equal(t, []string{"id", "reach"}, res.Columns)
	require.Len(t, res.Rows, 1)
	require.Equal(t, "i-1", res.Rows[0]["id"])
	require.EqualValues(t, 2, res.Rows[0]["reach"])
}

// The certificate query hid every expired certificate (days >= 0), the worse
// outage; it lists them first, flagged, and leaves out a certificate whose
// expiry was never read rather than calling it due today.
func TestExpiringCertsListsExpiredFlagged(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	cert := func(id, expires, days string) asset.Asset {
		return asset.Asset{ID: id, Name: id, Type: "acm_certificate", Provider: "aws",
			Metadata: map[string]string{"expires_at": expires, "days_until_expiry": days}}
	}
	assets := []asset.Asset{
		cert("expired", "2026-12-20T00:00:00Z", "-4"),
		cert("soon", "2026-12-30T00:00:00Z", "6"),
		cert("later", "2027-06-01T00:00:00Z", "159"),
		cert("unread", "", ""),
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{}, nil))
	res, err := svc.RunNamedQuery(ctx, "expiring_certs_on_exposed_services", nil)
	require.NoError(t, err)
	require.Len(t, res.Rows, 2)
	require.Equal(t, "expired", res.Rows[0]["id"])
	require.Equal(t, true, res.Rows[0]["expired"])
	require.Equal(t, "soon", res.Rows[1]["id"])
	require.Equal(t, false, res.Rows[1]["expired"])
	require.ElementsMatch(t, []string{"expired", "soon"}, nodeIDs(res.Nodes))
}
