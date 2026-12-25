//go:build integration

package finding

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The category, provider, search and check-set filters run in ClickHouse over
// every open finding, so a match outside the first page is still found, and the
// search reads each finding's latest title, not an old one.
func TestCHRepo_CheckFiltersNarrowListAndClusters(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	sfx := time.Now().Format("150405.000000")
	src := "supply-chk-" + sfx // a multi-provider source: the asset or the check id names the provider
	other := "chk-other-" + sfx
	t.Cleanup(func() { _ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE source IN (?, ?)", src, other) })

	now := time.Now().Truncate(time.Second)
	mk := func(id, source, check, title string) Finding {
		return Finding{ID: id + "-" + sfx, Source: source, Type: "posture", Severity: SeverityHigh,
			Title: title, ResourceID: "res-" + id + "-" + sfx, CheckID: check + "-" + sfx, DetectedAt: now}
	}
	public := mk("public", src, "aws-ec2-public-ip", "Instance has a public IP")
	trail := mk("trail", src, "aws-cloudtrail-off", "CloudTrail flow log disabled")
	dns := mk("dns", src, "gcp-dns-dangling", "Dangling DNS record")
	k8sAdmin := mk("k8sadmin", src, "k8s-cluster-admin", "Binding grants cluster-admin")
	iamAdmin := mk("iamadmin", src, "iam-cluster-admin", "Role can bind cluster-admin")
	renamed := mk("renamed", src, "aws-vpc-x", "VPC flow log missing")
	elsewhere := mk("elsewhere", other, "aws-ec2-public-ip", "Instance has a public IP")
	require.NoError(t, repo.Upsert(ctx, []Finding{public, trail, dns, k8sAdmin, iamAdmin, renamed, elsewhere}))
	renamed.Title = "VPC is misconfigured"
	require.NoError(t, repo.Upsert(ctx, []Finding{renamed}))

	ids := func(fs []Finding) []string {
		out := make([]string, 0, len(fs))
		for _, f := range fs {
			out = append(out, f.ID)
		}
		slices.Sort(out)
		return out
	}
	checks := func(cs []Cluster) []string {
		out := make([]string, 0, len(cs))
		for _, c := range cs {
			out = append(out, c.CheckID)
		}
		slices.Sort(out)
		return out
	}
	want := func(fs ...Finding) ([]string, []string) {
		var i, c []string
		for _, f := range fs {
			i = append(i, f.ID)
			c = append(c, f.CheckID)
		}
		slices.Sort(i)
		slices.Sort(c)
		return i, c
	}

	cases := []struct {
		name   string
		filter Filter
		want   []Finding
	}{
		{"audit category", Filter{Category: "audit"}, []Finding{trail}},
		{"exposure category", Filter{Category: "exposure"}, []Finding{public}},
		{"dns category", Filter{Category: "dns"}, []Finding{dns}},
		{"privesc excludes the k8s check", Filter{Category: "privesc"}, []Finding{iamAdmin}},
		{"k8s category", Filter{Category: "k8s"}, []Finding{k8sAdmin}},
		{"gcp provider", Filter{Provider: "gcp"}, []Finding{dns}},
		// A supply source spans providers: with no inventory row behind the
		// resource only a check-id prefix names one, and none here is GitHub's.
		{"a check prefix names the provider of an uninventoried resource", Filter{Provider: "kubernetes"}, []Finding{k8sAdmin}},
		{"unknown holds what nothing resolves", Filter{Provider: ProviderUnknown}, []Finding{iamAdmin}},
		{"search reads the latest title", Filter{Search: "FLOW LOG"}, []Finding{trail}},
		{"search matches a resource id", Filter{Search: "res-dns-"}, []Finding{dns}},
		{"exact check set", Filter{CheckIDIn: []string{public.CheckID, dns.CheckID}}, []Finding{public, dns}},
		{"filters combine", Filter{Provider: "aws", Category: "audit"}, []Finding{trail}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantIDs, wantChecks := want(c.want...)
			for _, byScore := range []bool{false, true} {
				f := c.filter
				f.Source, f.SortByScore = src, byScore
				got, err := repo.List(ctx, f)
				require.NoError(t, err)
				require.Equal(t, wantIDs, ids(got), "List (by score: %v)", byScore)
			}
			f := c.filter
			f.Source = src
			clusters, total, err := repo.Clusters(ctx, f, ClusterPage{})
			require.NoError(t, err)
			require.Equal(t, wantChecks, checks(clusters))
			require.Equal(t, len(wantChecks), total, "total_checks counts the filtered clusters")
		})
	}

	// Without a source the filters still run on the server: the other
	// source's finding on the same check is found too. A cluster is one
	// (source, check) pair, so it is its own cluster, not an instance of this one.
	clusters, total, err := repo.Clusters(ctx, Filter{CheckIDIn: []string{public.CheckID}}, ClusterPage{})
	require.NoError(t, err)
	require.Equal(t, 2, total)
	bySource := map[string]Cluster{}
	for _, c := range clusters {
		require.Equal(t, public.CheckID, c.CheckID)
		bySource[c.Source] = c
	}
	require.Len(t, bySource, 2)
	require.Equal(t, 1, bySource[src].Instances)
	require.Equal(t, 1, bySource[other].Instances)
}
