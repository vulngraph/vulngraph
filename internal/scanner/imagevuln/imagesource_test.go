package imagevuln

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

// sourcedFS is a fixture view that knows which annotations its manifest set.
type sourcedFS struct {
	annotatedFS
	manifest map[string]bool
}

func (s sourcedFS) ManifestAnnotation(key string) bool { return s.manifest[key] }

func TestIdentifySource(t *testing.T) {
	const rev = "0123456789abcdef0123456789abcdef01234567"
	both := map[string]bool{annotationSource: true, annotationRevision: true}
	for _, tc := range []struct {
		name     string
		ann      map[string]string
		manifest map[string]bool
		want     SourceIdentity
	}{
		{"annotation with commit", map[string]string{annotationSource: "https://github.com/example-org/payments-api", annotationRevision: rev}, both,
			SourceIdentity{Repo: "example-org/payments-api", Revision: rev, Origin: SourceOriginAnnotation}},
		{"label only: may be the base's", map[string]string{annotationSource: "https://github.com/example-org/payments-api.git", annotationRevision: rev}, nil,
			SourceIdentity{Repo: "example-org/payments-api", Revision: rev, Origin: SourceOriginLabel}},
		{"git+https and a trailing slash", map[string]string{annotationSource: "git+https://github.com/example-org/svc/"}, both,
			SourceIdentity{Repo: "example-org/svc", Origin: SourceOriginAnnotation}},
		{"revision from a label beside an annotated source is dropped",
			map[string]string{annotationSource: "https://github.com/example-org/svc", annotationRevision: rev},
			map[string]bool{annotationSource: true},
			SourceIdentity{Repo: "example-org/svc", Origin: SourceOriginAnnotation}},
		{"a revision that is not a commit is dropped", map[string]string{annotationSource: "https://github.com/example-org/svc", annotationRevision: "v1.2.3"}, both,
			SourceIdentity{Repo: "example-org/svc", Origin: SourceOriginAnnotation}},
		{"uppercase hex is folded", map[string]string{annotationSource: "https://github.com/example-org/svc", annotationRevision: "ABCDEF0"}, both,
			SourceIdentity{Repo: "example-org/svc", Revision: "abcdef0", Origin: SourceOriginAnnotation}},
		{"another forge names nothing", map[string]string{annotationSource: "https://gitlab.com/example-org/svc"}, both, SourceIdentity{}},
		{"a path inside the repository names nothing", map[string]string{annotationSource: "https://github.com/example-org/svc/tree/main"}, both, SourceIdentity{}},
		{"plain http names nothing", map[string]string{annotationSource: "http://github.com/example-org/svc"}, both, SourceIdentity{}},
		{"dot segments name nothing", map[string]string{annotationSource: "https://github.com/example-org/.."}, both, SourceIdentity{}},
		{"no source", map[string]string{annotationRevision: rev}, both, SourceIdentity{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := sourcedFS{annotatedFS: annotatedFS{MapFS: fstest.MapFS{}, ann: tc.ann}, manifest: tc.manifest}
			require.Equal(t, tc.want, identifySource(root))
		})
	}
	require.Equal(t, SourceIdentity{}, identifySource(fstest.MapFS{}), "a mounted rootfs has no annotations: unknown")
}
