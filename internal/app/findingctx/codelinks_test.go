package findingctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeOwnership struct {
	edges []asset.Edge
	err   error
}

func (f fakeOwnership) EdgesOut(_ context.Context, src, typ string) ([]asset.Edge, error) {
	var out []asset.Edge
	for _, e := range f.edges {
		if e.SrcID == src && e.EdgeType == typ {
			out = append(out, e)
		}
	}
	return out, f.err
}

func (f fakeOwnership) EdgesInto(_ context.Context, dst, typ string) ([]asset.Edge, error) {
	var out []asset.Edge
	for _, e := range f.edges {
		if e.DstID == dst && e.EdgeType == typ {
			out = append(out, e)
		}
	}
	return out, f.err
}

type fakeResourceFindings []finding.Finding

func (f fakeResourceFindings) ByResourceIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []finding.Finding
	for _, x := range f {
		if want[x.ResourceID] {
			out = append(out, x)
		}
	}
	return out, nil
}

func codeLinkFixture() (fakeOwnership, fakeResourceFindings, finding.Finding, finding.Finding) {
	live := finding.Finding{ID: "live", Source: "cspm", CheckID: "aws-s3-no-versioning", ResourceID: "my-bucket"}
	declared := finding.Finding{ID: "iac:org/infra:modules/data/aws_s3_bucket.assets:aws-s3-no-versioning", Source: "iac",
		CheckID: "aws-s3-no-versioning", ResourceType: "github_repo", ResourceID: "org/infra",
		Metadata: map[string]string{"iac_resource": "modules/data/aws_s3_bucket.assets", "iac_file": "modules/data/s3.tf", "iac_line": "4"}}
	other := finding.Finding{ID: "other-check", Source: "iac", CheckID: "aws-s3-no-lifecycle", ResourceID: "org/infra",
		Metadata: map[string]string{"iac_resource": "modules/data/aws_s3_bucket.assets"}}
	edges := fakeOwnership{edges: []asset.Edge{{SrcID: "my-bucket", SrcType: "s3_bucket", DstID: "org/infra", DstType: "github_repo",
		EdgeType: "defined_in", Properties: map[string]string{"address": "aws_s3_bucket.assets"}}}}
	return edges, fakeResourceFindings{live, declared, other}, live, declared
}

func TestCodeLinks_BothDirections(t *testing.T) {
	edges, found, live, declared := codeLinkFixture()
	s := (&Service{}).WithCodeLinks(edges, found)

	links, known, err := s.codeLinks(context.Background(), live)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, []CodeLink{{FindingID: declared.ID, Source: "iac", Repo: "org/infra",
		Resource: "modules/data/aws_s3_bucket.assets", File: "modules/data/s3.tf", Line: 4}}, links)

	links, known, err = s.codeLinks(context.Background(), declared)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, []CodeLink{{FindingID: "live", Source: "cspm", Repo: "org/infra", Resource: "my-bucket"}}, links)
}

// A failed read is unknown, not "no link"; nothing wired is unknown too.
func TestCodeLinks_UnknownIsNotNone(t *testing.T) {
	edges, found, live, _ := codeLinkFixture()
	edges.err = errors.New("timeout")
	_, known, err := (&Service{}).WithCodeLinks(edges, found).codeLinks(context.Background(), live)
	require.Error(t, err)
	require.False(t, known)

	_, known, _ = (&Service{}).codeLinks(context.Background(), live)
	require.False(t, known)
}

func TestDeclaredAddress(t *testing.T) {
	for in, want := range map[string]string{
		"aws_s3_bucket.b":                      "aws_s3_bucket.b",
		"modules/db/aws_db_instance.db":        "aws_db_instance.db",
		"module.net.aws_security_group.web[0]": "aws_security_group.web",
		`module.a["x"].aws_iam_role.r["k"]`:    "aws_iam_role.r",
		"deploy/app.yaml#Deployment/prod/api":  "",
		"Dockerfile":                           "",
	} {
		require.Equal(t, want, declaredAddress(in), in)
	}
}
