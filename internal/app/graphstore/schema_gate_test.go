package graphstore

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// SchemaVersion is the registry fingerprint: stable for one registry, and
// moved by any change to it, so a snapshot of another schema is refused
// without anyone remembering to bump a constant.
func TestSchemaVersionIsTheRegistryFingerprint(t *testing.T) {
	require.Regexp(t, regexp.MustCompile(`^fp-[0-9a-f]{16}$`), SchemaVersion)
	require.Equal(t, SchemaVersion, registryFingerprint(), "deterministic")
	saved := graphschema.Rels[0].Loaded
	t.Cleanup(func() { graphschema.Rels[0].Loaded = saved })
	graphschema.Rels[0].Loaded = !saved
	require.NotEqual(t, SchemaVersion, registryFingerprint(), "a loaded-set change moves the fingerprint")
}
