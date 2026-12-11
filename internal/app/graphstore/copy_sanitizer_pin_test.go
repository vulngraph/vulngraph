package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// graphmem.CopyValue mirrors csvSanitizer so a native graph holds what a
// COPY-loaded Ladybug graph holds; this pins the two replacers together.
func TestCopyValueSanitizesAsCSVSanitizer(t *testing.T) {
	for _, s := range []string{"a|b", "a\r\nb", "a\rb", "a\nb", "|\n|\r", " lead", "trail ", `q"uote\`, "é|ü"} {
		v, err := graphmem.CopyValue(s)
		require.NoError(t, err)
		assert.Equal(t, graphmem.Str(csvSanitizer.Replace(s)), v, "%q", s)
	}
}
