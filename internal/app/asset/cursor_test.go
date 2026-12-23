package asset

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCursorKeepsNanosecondPrecision(t *testing.T) {
	ls := time.Date(2026, 12, 1, 10, 30, 15, 987654321, time.UTC)
	got, id, err := decodeCursor(EncodeCursor(Asset{ID: "x|y", LastSeen: ls}))
	require.NoError(t, err)
	require.Equal(t, "x|y", id)
	require.Equal(t, ls.UnixNano(), got.UnixNano())
}
