package graphschema

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEdgeFreshnessWindowMatchesCond(t *testing.T) {
	require.Contains(t, EdgeFreshnessCond, fmt.Sprintf("INTERVAL %d HOUR", int(EdgeFreshnessWindow/time.Hour)))
	require.Equal(t, 48*time.Hour, EdgeFreshnessWindow)
}
