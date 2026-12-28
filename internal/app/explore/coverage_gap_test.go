package explore

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// estateInventory holds packages, container images and S3 buckets, and the
// managed clusters clusters says; Kubernetes assets only as many as k8sPods.
type estateInventory struct {
	clusters asset.ClusterCoverageReport
	err      error
	k8sPods  int
}

func (e estateInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"package": 62626, "container_image": 914, "s3_bucket": 40, "k8s_pod": e.k8sPods}}, nil
}

func (e estateInventory) ClusterCoverage(context.Context) (asset.ClusterCoverageReport, error) {
	return e.clusters, e.err
}

func eksClusters(account string, covered, uncovered int) []asset.ClusterCoverage {
	var out []asset.ClusterCoverage
	for range uncovered {
		out = append(out, asset.ClusterCoverage{Type: "eks_cluster", AccountID: account, State: asset.ClusterNoConnector, Reason: asset.ReasonNoKubernetesConnector})
	}
	for range covered {
		out = append(out, asset.ClusterCoverage{Type: "eks_cluster", AccountID: account, State: asset.ClusterCovered})
	}
	return out
}

func TestQuestionMentions_SingleWordsAndSynonyms(t *testing.T) {
	got := QuestionMentions("How many packages, images and buckets are there?")
	for _, want := range []string{"package", "container_image", "s3_bucket", "gcs_bucket"} {
		require.Contains(t, got, want)
	}
	require.Contains(t, QuestionMentions("list the lambdas"), "lambda_function")
	require.Contains(t, QuestionMentions("how many repos"), "github_repo")
	require.NotContains(t, QuestionTypes("how many packages"), "package", "a single word never names a type for substitution")
	require.NotContains(t, QuestionTypes("which roles can read the payments bucket"), "s3_bucket")
}

// wideEstate holds every type the negative cases name, so a substitution
// warning would fire if a single word or a synonym could raise one.
type wideEstate struct{ coveredClusters }

func (wideEstate) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"iam_role": 10, "s3_bucket": 4, "gcs_bucket": 2, "oci_bucket": 1,
		"lambda_function": 3, "cloud_function": 2, "github_repo": 5, "container_image": 9, "ec2_instance": 6, "k8s_pod": 7,
		"github_workflow": 2}}, nil
}

// A question whose object is another type ("the payments bucket") answered
// with the type it asks about (roles) is a correct answer: no substitution
// warning, and no count of a type the query never read.
func TestPrunedCoverage_SingleWordsNeverFlagASubstitution(t *testing.T) {
	cases := []struct{ question, cypher, typ string }{
		{"which roles can read the payments bucket", "MATCH (r:IamRole {type: 'iam_role'})-[:CanAccess]->(b:Asset) RETURN r", "iam_role"},
		{"which roles can invoke the billing function", "MATCH (r:IamRole {type: 'iam_role'}) RETURN r", "iam_role"},
		{"which roles can a repo assume", "MATCH (r:IamRole {type: 'iam_role'}) RETURN r", "iam_role"},
		{"which roles does the lambda named x assume", "MATCH (r:IamRole {type: 'iam_role'}) RETURN r", "iam_role"},
		{"which instances run a vulnerable image", "MATCH (a:Asset {type: 'ec2_instance'}) RETURN a", "ec2_instance"},
		{"are any pods running as root", "MATCH (p:K8sWorkload {type: 'k8s_pod'}) RETURN p", "k8s_pod"},
	}
	for _, tc := range cases {
		t.Run(tc.question, func(t *testing.T) {
			cy := &noneLoaded{}
			w := strings.Join(PrunedCoverage(context.Background(), wideEstate{}, cy, NLCoverage(tc.question, tc.cypher), assetsPageCount), "\n")
			require.NotContains(t, w, "the question names")
			require.Equal(t, []string{tc.typ}, cy.counted, "only the query's own type is compared")
		})
	}
}

// A query that answers with a wrong sibling type is still flagged: a word the
// question mentions ("buckets", "functions") never excuses the type it
// should have filtered on.
func TestPrunedCoverage_WrongSiblingTypeIsFlagged(t *testing.T) {
	cases := []struct{ question, cypher, asked string }{
		{"how many lambda functions are public", "MATCH (a:Asset {type: 'cloud_function'}) RETURN count(a) AS c", "lambda_function"},
		{"how many s3 buckets are public", "MATCH (a:Asset {type: 'gcs_bucket'}) RETURN count(a) AS c", "s3_bucket"},
		{"which container images are vulnerable", "MATCH (a:Asset {type: 'container'}) RETURN a", "container_image"},
	}
	for _, tc := range cases {
		t.Run(tc.question, func(t *testing.T) {
			w := strings.Join(PrunedCoverage(context.Background(), wideEstate{}, &noneLoaded{}, NLCoverage(tc.question, tc.cypher), assetsPageCount), "\n")
			require.Contains(t, w, "the question names "+tc.asked)
		})
	}
}

// A question about packages answered with container images says so, and
// says packages are not queryable through Cypher at all, never that a graph
// count failed.
func TestPrunedCoverage_PackageQuestionAnsweredWithImages(t *testing.T) {
	cy := &noneLoaded{}
	inv := estateInventory{}
	w := strings.Join(PrunedCoverage(context.Background(), inv, cy,
		NLCoverage("how many packages are there", "MATCH (a:Asset {type: 'container_image'}) RETURN count(*) AS image_count"), assetsPageCount), "\n")
	require.Contains(t, w, "package assets are not queryable through Cypher")
	require.Contains(t, w, "the Assets page filtered to type package")
	require.NotContains(t, w, "graph count failed")
	require.NotContains(t, cy.counted, "package", "Package is no Cypher label to count")

	w = strings.Join(PrunedCoverage(context.Background(), inv, cy,
		NLCoverage("which packages have known exploited vulnerabilities", "MATCH (a:Asset) WHERE a.has_kev = 1 RETURN a"), assetsPageCount), "\n")
	require.Contains(t, w, "package assets are not queryable through Cypher", "an untyped answer to a package question is no package list")

	w = strings.Join(PrunedCoverage(context.Background(), inv, cy,
		CoverageTypes("MATCH (a:Asset) WHERE a.type = 'package' RETURN count(a) AS c"), assetsPageCount), "\n")
	require.Contains(t, w, "package assets are not queryable through Cypher")
	require.NotContains(t, w, "graph count failed")
}

// A question naming packages whose query answers about another type it also
// names (images that ship packages) is no package gap, and neither is a
// structured spec, which serves packages on demand.
func TestPrunedCoverage_PackageNamedBesideTheAnsweredType(t *testing.T) {
	inv := estateInventory{}
	w := PrunedCoverage(context.Background(), inv, &noneLoaded{},
		NLCoverage("which images ship vulnerable packages", "MATCH (a:Asset {type: 'container_image'}) RETURN a"), assetsPageCount)
	require.NotContains(t, strings.Join(w, "\n"), "not queryable through Cypher")
	require.NotContains(t, strings.Join(w, "\n"), "the question names")

	f := TypeFilter{Types: []string{"package"}, Mentioned: QuestionMentions("which packages are vulnerable"), Structured: true}
	require.NotContains(t, strings.Join(PrunedCoverage(context.Background(), inv, &noneLoaded{}, f, assetsPageCount), "\n"), "not queryable through Cypher")

	w = PrunedCoverage(context.Background(), inv, &noneLoaded{},
		NLCoverage("how many buckets", "MATCH (a:Asset {type: 's3_bucket'}) RETURN count(a)"), assetsPageCount)
	require.NotContains(t, strings.Join(w, "\n"), "the question names", "a word standing for several types is reached by any one")
}

// A Kubernetes answer while no Kubernetes connector reads inside the known
// managed clusters says its 0 is not a count, on a label-only query too.
func TestPrunedCoverage_KubernetesWithNoConnector(t *testing.T) {
	inv := estateInventory{clusters: asset.ClusterCoverageReport{Clusters: eksClusters("111111111111", 0, 16)}}
	for _, q := range []string{
		"MATCH (w:K8sWorkload) RETURN count(w) AS c",
		"MATCH (a:K8sWorkload {type: 'k8s_deployment'}) RETURN a",
		"MATCH (a:K8sWorkload) WHERE a.type STARTS WITH 'k8s_' RETURN a",
	} {
		w := PrunedCoverage(context.Background(), inv, &noneLoaded{}, CoverageTypes(q), assetsPageCount)
		require.NotEmpty(t, w, q)
		require.Contains(t, w[0], "no Kubernetes connector reads inside any of the 16 known managed clusters", q)
		require.Contains(t, w[0], "16 no Kubernetes connector for this cluster", q)
		require.Contains(t, w[0], "is not a count", q)
	}

	f := NLCoverage("how many pods are there", "MATCH (a:Asset) RETURN count(a)")
	require.Contains(t, strings.Join(PrunedCoverage(context.Background(), inv, &noneLoaded{}, f, assetsPageCount), "\n"), "16 known managed clusters")

	require.NotContains(t, strings.Join(PrunedCoverage(context.Background(), inv, &noneLoaded{},
		CoverageTypes("MATCH (a:Asset {type: 's3_bucket'}) RETURN a"), assetsPageCount), "\n"), "managed clusters", "a non-Kubernetes answer has no cluster gap")
}

func TestPrunedCoverage_KubernetesPartialUnreadAndScoped(t *testing.T) {
	q := CoverageTypes("MATCH (w:K8sWorkload) RETURN count(w) AS c")

	partial := estateInventory{k8sPods: 30, clusters: asset.ClusterCoverageReport{Clusters: eksClusters("111111111111", 2, 3)}}
	w := PrunedCoverage(context.Background(), partial, &noneLoaded{}, q, assetsPageCount)
	require.Contains(t, w[0], "3 of the 5 known managed clusters have no Kubernetes connector")

	covered := estateInventory{k8sPods: 30, clusters: asset.ClusterCoverageReport{Clusters: eksClusters("111111111111", 2, 0)}}
	require.Empty(t, PrunedCoverage(context.Background(), covered, &noneLoaded{}, q, assetsPageCount))

	unread := estateInventory{err: errors.New("boom")}
	w = PrunedCoverage(context.Background(), unread, &noneLoaded{}, q, assetsPageCount)
	require.Equal(t, []string{asset.ClusterCoverageUnreadGap}, w, "unread coverage is unknown, never covered")

	require.Equal(t, []string{asset.ClusterCoverageUnreadGap}, PrunedCoverage(context.Background(), nil, nil, q, assetsPageCount))

	mixed := estateInventory{clusters: asset.ClusterCoverageReport{Clusters: append(eksClusters("111111111111", 1, 0), eksClusters("222222222222", 0, 4)...)}}
	sc, ok := estatescope.New([]string{"111111111111"})
	require.True(t, ok)
	require.Empty(t, PrunedCoverage(estatescope.With(context.Background(), sc), mixed, &noneLoaded{}, q, assetsPageCount),
		"a credential limited to an account is told about its own clusters only")
}
