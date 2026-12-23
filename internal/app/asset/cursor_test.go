package asset

import (
	"encoding/base64"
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

// A cursor cut before the list order became id ASC would skip or repeat
// rows under the new order: it is refused, so the client starts over.
func TestCursorRefusesAnUnversionedCursor(t *testing.T) {
	old := base64.RawURLEncoding.EncodeToString([]byte("1764585015987654321|x|y"))
	_, _, err := decodeCursor(old)
	require.ErrorIs(t, err, ErrBadCursor)

	_, _, err = listQuery(Filter{Cursor: old})
	require.ErrorIs(t, err, ErrBadCursor)
}
