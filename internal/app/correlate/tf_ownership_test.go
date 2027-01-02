package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

func declaredTF(repo, address, targetARN, targetID string) asset.Asset {
	meta := map[string]string{
		"repo":    repo,
		"address": address,
	}
	if targetARN != "" {
		meta["target_arn"] = targetARN
	}
	if targetID != "" {
		meta["target_id"] = targetID
	}
	return asset.Asset{
		ID:       "declared_tf_resource:" + repo + ":" + address,
		Type:     "declared_tf_resource",
		Name:     address,
		Metadata: meta,
	}
}

func TestTFOwnership_IamRoleARNMatchEmitsHighConfidenceEdge(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "arn:aws:iam::123:role/app", Type: "iam_role", Name: "app"},
		declaredTF("org/infra-repo", "aws_iam_role.app", "arn:aws:iam::123:role/app", ""),
	})
	edges := TFOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	e := edges[0]
	require.Equal(t, "defined_in", e.EdgeType)
	require.Equal(t, "arn:aws:iam::123:role/app", e.SrcID)
	require.Equal(t, "iam_role", e.SrcType)
	require.Equal(t, "org/infra-repo", e.DstID)
	require.Equal(t, "github_repo", e.DstType)
	require.Equal(t, "high", e.Properties["confidence"])
	require.Equal(t, "iac_terraform", e.Properties["provenance"])
}

func TestTFOwnership_AssetLabelLiveTypeMatchEmitsEdge(t *testing.T) {
	// lambda_function is not in graphstore's assetTypeToNode map, so it maps
	// to the catch-all NodeAsset label and routes to DefinedInAsset.
	g := NewGraph([]asset.Asset{
		{ID: "arn:aws:lambda:eu-west-1:123:function:app", Type: "lambda_function", Name: "app"},
		declaredTF("org/infra-repo", "aws_lambda_function.app", "arn:aws:lambda:eu-west-1:123:function:app", ""),
	})
	edges := TFOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	e := edges[0]
	require.Equal(t, "arn:aws:lambda:eu-west-1:123:function:app", e.SrcID)
	require.Equal(t, "lambda_function", e.SrcType)
	require.Equal(t, "high", e.Properties["confidence"])
	require.Equal(t, "iac_terraform", e.Properties["provenance"])
}

func TestTFOwnership_UnroutableLiveTypeNeverEmitsEdge(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "subnet-123", Type: "subnet", Name: "app-subnet"},
		declaredTF("org/infra-repo", "aws_subnet.app", "", "subnet-123"),
	})
	require.Empty(t, TFOwnership{}.Correlate(g))
}

func TestTFOwnership_TargetIDMatchWhenNoARN(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "my-bucket", Type: "s3_bucket", Name: "my-bucket"},
		declaredTF("org/infra-repo", "aws_s3_bucket.app", "", "my-bucket"),
	})
	edges := TFOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	require.Equal(t, "my-bucket", edges[0].SrcID)
	require.Equal(t, "s3_bucket", edges[0].SrcType)
}

func TestTFOwnership_NetworkAndInstancePaths(t *testing.T) {
	for _, tc := range []struct{ kind, address, id string }{
		{"security_group", "aws_security_group.db", "sg-test"},
		{"ec2_instance", "aws_instance.app", "i-test"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			d := declaredTF("example/infra", tc.address, "", tc.id)
			d.Metadata["file_path"] = "infra/main.tf"
			edges := TFOwnership{}.Correlate(NewGraph([]asset.Asset{{ID: tc.id, Type: tc.kind}, d}))
			require.Len(t, edges, 1)
			require.Equal(t, "infra/main.tf", edges[0].Properties["path"])
			require.Equal(t, tc.address, edges[0].Properties["address"])
		})
	}
}

func TestTFOwnership_DifferentFilesDoNotChooseAPath(t *testing.T) {
	a := declaredTF("example/infra", "aws_security_group.a", "", "sg-test")
	b := declaredTF("example/infra", "aws_security_group.b", "", "sg-test")
	a.Metadata["file_path"], b.Metadata["file_path"] = "a.tf", "b.tf"
	edges := TFOwnership{}.Correlate(NewGraph([]asset.Asset{{ID: "sg-test", Type: "security_group"}, a, b}))
	require.Len(t, edges, 1)
	require.Empty(t, edges[0].Properties["path"])
	other := edges[0]
	other.Properties = map[string]string{"path": "other.tf", "confidence": "high", "rule": "other"}
	for _, candidates := range [][]asset.Edge{{edges[0], other}, {other, edges[0]}} {
		merged := dedupe(candidates)
		require.Len(t, merged, 1)
		require.Empty(t, merged[0].Properties["path"])
	}
}

func TestTFOwnership_NoLiveMatchNoEdge(t *testing.T) {
	g := NewGraph([]asset.Asset{
		declaredTF("org/infra-repo", "aws_iam_role.app", "arn:aws:iam::123:role/app", ""),
	})
	require.Empty(t, TFOwnership{}.Correlate(g))
}

func TestTFOwnership_MissingRepoNoEdge(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "arn:aws:iam::123:role/app", Type: "iam_role", Name: "app"},
		declaredTF("", "aws_iam_role.app", "arn:aws:iam::123:role/app", ""),
	})
	require.Empty(t, TFOwnership{}.Correlate(g), "repo==\"\" must skip, no edge")
}

// TestTFOwnershipSafeLiveTypes_ExcludesUnsafeRoutes pins the excluded live types.
// subnet/elastic_ip/sqs_queue/ecr_repository/ecs_cluster are excluded because they
// would mis-route or have no graph engine node at all.
func TestTFOwnershipSafeLiveTypes_ExcludesUnsafeRoutes(t *testing.T) {
	unsafe := []string{"subnet", "elastic_ip", "sqs_queue", "ecr_repository", "ecs_cluster"}
	for _, lt := range unsafe {
		require.False(t, tfOwnershipSafeLiveTypes[lt], "%s must not be in the TF ownership safe set", lt)
	}
	require.True(t, tfOwnershipSafeLiveTypes["iam_role"])
	require.True(t, tfOwnershipSafeLiveTypes["lambda_function"])
	require.True(t, tfOwnershipSafeLiveTypes["s3_bucket"])
	require.True(t, tfOwnershipSafeLiveTypes["security_group"])
	require.True(t, tfOwnershipSafeLiveTypes["ec2_instance"])
}

// iac.TFIdentifierTypes decides which Terraform types keep their state id; it
// must name exactly the live types this rule can join an id to. A joinable type
// no Terraform type maps onto would lose its id joins, and a mapped type outside
// the safe set would keep ids for nothing.
func TestTFIdentifierTypesCoverJoinableLiveTypes(t *testing.T) {
	mapped := map[string]bool{}
	for tfType, live := range iac.TFIdentifierTypes {
		require.Truef(t, tfOwnershipSafeLiveTypes[live], "%s maps to %s, which tf_ownership never joins", tfType, live)
		mapped[live] = true
	}
	for live := range tfOwnershipSafeLiveTypes {
		require.Truef(t, mapped[live], "no Terraform type in iac.TFIdentifierTypes maps to joinable type %s", live)
	}
}

func TestTFOwnership_ModuleInstances(t *testing.T) {
	live := []asset.Asset{
		{ID: "bucket-remote", Type: "s3_bucket"},
		{ID: "bucket-local", Type: "s3_bucket"},
	}
	remote := declaredTF("org/infra", "aws_s3_bucket.this", "", "bucket-remote")
	remote.Metadata["module_path"] = "module.net"
	remote.Metadata["module_source"] = "git::https://github.com/org/m.git//s3?ref=v3"
	remote.Metadata["module_ref"] = "v3"
	local := declaredTF("org/infra", "aws_s3_bucket.this", "", "bucket-local")
	local.Metadata["module_path"] = "module.s3"

	edges := TFOwnership{}.Correlate(NewGraph(append(live, remote, local)))
	require.Len(t, edges, 2)
	byDst := map[string]asset.Edge{}
	for _, e := range edges {
		byDst[e.SrcID] = e
	}

	r := byDst["bucket-remote"].Properties
	require.Equal(t, "medium", r["confidence"])
	require.Equal(t, "module.net", r["module_path"])
	require.Equal(t, "git::https://github.com/org/m.git//s3?ref=v3", r["module_source"])
	require.Equal(t, "v3", r["module_ref"])

	l := byDst["bucket-local"].Properties
	require.Equal(t, "high", l["confidence"])
	require.Equal(t, "module.s3", l["module_path"])
	require.NotContains(t, l, "module_source")
}

func TestTFOwnership_RootInstanceCarriesNoModuleProperties(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "bucket", Type: "s3_bucket"},
		declaredTF("org/infra", "aws_s3_bucket.this", "", "bucket"),
	})
	edges := TFOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	require.Equal(t, map[string]string{
		"origin": edgeOrigin, "rule": "tf_ownership", "confidence": "high",
		"provenance": "iac_terraform", "address": "aws_s3_bucket.this",
	}, edges[0].Properties)
}
