package correlate

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The sentinel node types correlate writes as edge destinations must be the
// ones blast-radius counts leave out (graphschema.SentinelNodeTypes).
func TestSentinelDestinationsAreDeclared(t *testing.T) {
	for _, typ := range []string{SecretWildcardType, "internet", "data_class"} {
		assert.True(t, graphschema.IsSentinelNodeType(typ), typ)
	}
}
