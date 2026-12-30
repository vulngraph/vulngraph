package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFacetsExcludeRepositoryScopeRegions(t *testing.T) {
	lf := newListFake()
	lf.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance", Provider: ProviderAWS, Region: "us-east-1"}
	lf.assets["repo"] = Asset{ID: "repo", Type: "github_repo", Provider: ProviderGitHub, Region: "global"}
	lf.assets["workflow"] = Asset{ID: "workflow", Type: "github_workflow", Provider: ProviderGitHub, Region: "acme/example"}
	lf.assets["unattributed"] = Asset{ID: "unattributed", Type: "cloud_account", Provider: ProviderAWS, Region: ""}
	l := listHandler(lf, nil, nil).list
	all, err := l.Facets(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, map[string]int{"us-east-1": 1, "global": 1}, all.ByRegion)
	code, err := l.Facets(context.Background(), KindCode)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"global": 1}, code.ByRegion)
}
