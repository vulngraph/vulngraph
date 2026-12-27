package finding

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A cluster is one check from one source: an IaC declaration of a check never
// counts among the live instances of it, so a cluster's instance count is the
// live count every other surface shows. Resources are counted exactly.
func TestClustersQuery_GroupsBySourceAndCheck(t *testing.T) {
	for name, f := range map[string]Filter{
		"unfiltered (full-table read)": {},
		"filtered (argMax read)":       {Source: "cspm"},
	} {
		t.Run(name, func(t *testing.T) {
			q, _ := clustersQuery(f, ClusterPage{})
			// One spacing for both query forms: single spaces, none after a comma.
			compact := strings.ReplaceAll(strings.ReplaceAll(strings.Join(strings.Fields(q), " "), ", ", ","), " = ", "=")
			require.Contains(t, compact, "GROUP BY source,check_id,granted_by", q,
				"a privilege-escalation check clusters per granting statement: one shared policy is one row")
			require.Contains(t, compact, "tags['"+GrantedByKey+"']")
			require.Contains(t, compact, "countIf(escalation='"+EscalationUnknown+"')", "proven and unknown escalations are counted apart")
			require.NotContains(t, compact, "any(source)")
			require.NotContains(t, compact, "uniq(resource_id)")
			require.Contains(t, q, topFindingIDExpr, "a score tie picks the same top finding on every read")
			require.Equal(t, 5, strings.Count(q, topInstanceKey), "the top finding and its title, severity, fix and band are one instance")
			require.NotContains(t, compact, ",score)", "argMax(_, score) picks an arbitrary instance on a score tie")
		})
	}
}

// ?limit= shortens the page and never lengthens it past clusterLimit; the
// limit and then the offset are the statement's last arguments in both query
// forms.
func TestClustersQuery_Limit(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Filter
		want int
	}{
		{"default", Filter{}, clusterLimit},
		{"top few", Filter{Limit: 5}, 5},
		{"filtered top few", Filter{Source: "cspm", Limit: 5}, 5},
		{"at the cap", Filter{Limit: clusterLimit}, clusterLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, args := clustersQuery(tc.f, ClusterPage{Offset: 7})
			require.Equal(t, []any{tc.want, 7}, args[len(args)-2:])
		})
	}
}

func TestParseClusterFilter_Limit(t *testing.T) {
	for _, tc := range []struct {
		query   string
		want    int
		wantErr bool
	}{
		{"", 0, false},
		{"limit=5", 5, false},
		{"limit=500", 500, false},
		{"limit=0", 0, true},
		{"limit=501", 0, true},
		{"limit=x", 0, true},
	} {
		t.Run(tc.query, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			require.NoError(t, err)
			f, _, err := ParseClusterFilter(q)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, f.Limit)
		})
	}
}

// titlesOf is what the cluster query aggregates over instance titles: the
// min and max title, and the min and max of the byte-reversed titles.
func titlesOf(titles ...string) sharedTitles {
	rev := make([]string, len(titles))
	for i, s := range titles {
		rev[i] = reverseBytes(s)
	}
	return sharedTitles{lo: slices.Min(titles), hi: slices.Max(titles), revLo: slices.Min(rev), revHi: slices.Max(rev)}
}

// A vm_vuln cluster of three resources took its top instance's title, naming
// one AMI and "1 instance". The title is what every instance shares: the
// prefix and the suffix, joined by "…", with no per-member count or dangling
// connector; too little shared falls back to the check id and the count.
func TestClusterTitle(t *testing.T) {
	const check = "CVE-2026-42508"
	for _, tc := range []struct {
		name   string
		titles []string
		want   string
	}{
		{"one title throughout", []string{"Alpha", "Alpha"}, "Alpha"},
		{"fleets on different AMIs", []string{
			"CVE-2026-42508 in snapd 2.78 on 1 instance (ami 1/ami-0a)",
			"CVE-2026-42508 in snapd 2.78 on 1 instance (ami 1/ami-05)",
			"CVE-2026-42508 in snapd 2.78 on 2 instances (ami 1/ami-0d)",
		}, "CVE-2026-42508 in snapd 2.78"},
		{"versions differ mid-word", []string{
			"CVE-2026-42508 in snapd 2.78 on 1 instance (ami a)",
			"CVE-2026-42508 in snapd 2.77 on 3 instances (ami b)",
		}, "CVE-2026-42508 in snapd"},
		{"a name in the middle", []string{
			"EKS cluster prod-a has GuardDuty findings but is not in inventory",
			"EKS cluster dev-b has GuardDuty findings but is not in inventory",
		}, "EKS cluster … has GuardDuty findings but is not in inventory"},
		{"an image reference in the middle", []string{
			"Container image registry/app:1.2 could not be scanned",
			"Container image registry/web:3.4 could not be scanned",
		}, "Container image … could not be scanned"},
		{"a trailing version is kept", []string{
			"Host web-1 runs openssl 1.1.1",
			"Host web-2 runs openssl 1.1.1",
		}, "Host … runs openssl 1.1.1"},
		{"a suffix only", []string{"web-1 runs openssl 1.1.1", "db-2 runs openssl 1.1.1"}, "… runs openssl 1.1.1"},
		{"one title runs on from another", []string{"S3 bucket is public", "S3 bucket is public on 2 buckets"}, "S3 bucket is public"},
		{"nothing shared", []string{"Alpha", "Beta"}, check + " (3 resources)"},
		{"one word shared", []string{"Public bucket a", "Public role b"}, check + " (3 resources)"},
		// The live shape: one CVE across kernel packages on fleets of
		// different AMIs shares only the CVE id, and the top member's title
		// named its AMI and "1 instance" on a row of three resources.
		{"packages and AMIs differ", []string{
			"CVE-2026-42508 in linux-aws 7.0.0-1021.22~24.04.1 on 1 instance (ami 1/ami-05)",
			"CVE-2026-42508 in linux-image-6.17 6.17.0-1003 on 1 instance (ami 1/ami-0d)",
			"CVE-2026-42508 in linux-modules-6.17 6.17.0-1003 on 2 instances (ami 1/ami-0a)",
		}, check + " (3 resources)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := clusterTitle(tc.titles[0], check, 3, titlesOf(tc.titles...))
			require.Equal(t, tc.want, got)
			require.NotContains(t, got, "1 instance", "a member's own count never titles the row")
		})
	}
	require.Equal(t, "a x (2 resources)", clusterTitle("a x", "", 2, titlesOf("a x", "b y")), "no check id falls back to the top title")
}

// ?band= keeps only the instances of that score band, on the latest
// enrichment's score_band (the column the summary's by_band counts), in both
// query forms, so the band's clusters add up to its by_band count; the band
// binds just before the page.
func TestClustersQuery_ScoreBand(t *testing.T) {
	for name, f := range map[string]Filter{
		"unfiltered (full-table read)": {},
		"filtered (argMax read)":       {Source: "cspm"},
	} {
		t.Run(name, func(t *testing.T) {
			q, args := clustersQuery(f, ClusterPage{Offset: 3, Band: "monitor"})
			require.Regexp(t, `fe ON legacy\.id ?= ?fe\.id\s+WHERE fe\.score_band = \?\s+\)`, q, "the band filters the joined instances, before the grouping")
			require.Equal(t, []any{"monitor", clusterLimit, 3}, args[len(args)-3:])
		})
	}
	q, args := clustersQuery(Filter{}, ClusterPage{})
	require.NotContains(t, q, "score_band = ?")
	require.Len(t, args, 2)

	_, page, err := ParseClusterFilter(url.Values{"band": {"monitor"}})
	require.NoError(t, err)
	require.Equal(t, "monitor", page.Band)
	_, _, err = ParseClusterFilter(url.Values{"band": {"low"}})
	require.Error(t, err, "an unknown band is refused, never ignored")
}
