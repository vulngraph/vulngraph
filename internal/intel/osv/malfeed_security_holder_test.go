package osv

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMalFeedDoesNotMatchSecurityHolder(t *testing.T) {
	rec, err := decodeMalRecord("example.json", strings.NewReader(`{"id":"MAL-2025-21003","affected":[{"package":{"ecosystem":"npm","name":"fs"},"versions":["0.0.1-security","0.0.2"]}]}`))
	require.NoError(t, err)
	require.Equal(t, []Package{{Ecosystem: "npm", Name: "fs", Version: "0.0.2"}}, rec.Affected)
}
