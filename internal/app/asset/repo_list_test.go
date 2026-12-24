package asset

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/stretchr/testify/require"
)

// A filter set ClickHouse refused to hold is a 422 that says what to narrow,
// never an opaque 500.
func TestList_FilterSetTooLargeSaysWhatToNarrow(t *testing.T) {
	lf := newListFake()
	lf.listErr = fmt.Errorf("List: %w", setLimitErr(&clickhouse.Exception{Code: chSetSizeLimitExceeded, Message: "Size of set exceeds max_bytes_in_set"}))
	code, _, body := getList(t, listHandler(lf, nil, nil), "running=yes")
	require.Equal(t, http.StatusUnprocessableEntity, code, body)
	require.Contains(t, body, FilterSetTooLargeDetail)

	lf.listErr = &clickhouse.Exception{Code: 241, Message: "memory limit"}
	code, _, _ = getList(t, listHandler(lf, nil, nil), "")
	require.Equal(t, http.StatusInternalServerError, code, "another ClickHouse error stays an internal error")
}
