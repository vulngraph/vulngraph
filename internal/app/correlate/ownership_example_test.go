package correlate

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The "Exposed assets no repo declares" catalogue question lists the asset
// types a defined_in edge can leave on the Asset label. A type the ownership
// rules start declaring must join that list, or the question hides it; a type
// they stop declaring must leave it, or every exposed one reads as unowned.
//
// The types come from the rules' InterestedIn. DeclaredIdentityOwnership also
// emits defined_in, but only from principals (IamRole label, DefinedInIamRole),
// so it adds none. A new file naming defined_in (EdgeDefinedIn,
// asset.EdgeTypeDefinedIn or the literal) fails the producer pin until it is
// classified here.
func TestUndeclaredExposedExampleListsTheDeclarableTypes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	// The rule constant, the asset package's copy, or the bare literal.
	producerRef := regexp.MustCompile(`EdgeDefinedIn|EdgeTypeDefinedIn|"defined_in"`)
	var producers []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "domain.go" {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		if producerRef.Match(src) {
			producers = append(producers, f)
		}
	}
	require.ElementsMatch(t, []string{"tf_ownership.go", "k8s_manifest_ownership.go", "image_ownership.go",
		"declared_identity.go"}, producers, "a defined_in producer changed: classify its source types here")

	notAssetSources := map[string]bool{
		"declared_tf_resource": true, "declared_k8s_workload": true, "declared_image_build": true, "declared_image_commit": true, "declared_image_source": true,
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
