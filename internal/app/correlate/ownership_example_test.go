package correlate

import (
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The "Exposed assets no repo declares" catalogue question lists the asset
// types a defined_in edge can leave on the Asset label. A type the ownership
// rules start declaring must join that list, or the question hides it; a type
// they stop declaring must leave it, or every exposed one reads as unowned.
func TestUndeclaredExposedExampleListsTheDeclarableTypes(t *testing.T) {
	notAssetSources := map[string]bool{
		"declared_tf_resource": true, "declared_k8s_workload": true, "declared_image_build": true,
		"github_repo": true, "iam_role": true, // IamRole label: DefinedInIamRole
		"k8s_deployment": true, "k8s_statefulset": true, "k8s_daemonset": true, "k8s_job": true, // K8sWorkload label
	}
	var want []string
	for _, rule := range []interface{ InterestedIn() []string }{TFOwnership{}, K8sManifestOwnership{}, ImageOwnership{}} {
		for _, typ := range rule.InterestedIn() {
			if !notAssetSources[typ] && !slices.Contains(want, typ) {
				want = append(want, typ)
			}
		}
	}

	ex, ok := graphschema.ExampleByID("exposed-assets-no-declaring-repo")
	require.True(t, ok)
	list := regexp.MustCompile(`(?s)a\.type IN \[(.*?)\]`).FindStringSubmatch(ex.Cypher)
	require.Len(t, list, 2, "the example no longer filters on a.type IN [...]")
	var got []string
	for _, m := range regexp.MustCompile(`'([a-z0-9_]+)'`).FindAllStringSubmatch(list[1], -1) {
		got = append(got, m[1])
	}
	require.ElementsMatch(t, want, got)
}
