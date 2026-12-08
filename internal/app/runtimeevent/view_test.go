package runtimeevent

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExpectedView_ConfirmedBy(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	proposed, err := json.Marshal(expectedView(&Expectation{Status: StatusProposed, AuthorKind: AuthorAgent, SetBy: "mcp:a", ExpiresAt: at}))
	require.NoError(t, err)
	require.NotContains(t, string(proposed), "confirmed_by", "a proposal has no confirmer")

	confirmed, err := json.Marshal(expectedView(&Expectation{
		Status: StatusConfirmed, AuthorKind: AuthorAgent, SetBy: "mcp:a", ConfirmedBy: "boss@x.example", ExpiresAt: at,
	}))
	require.NoError(t, err)
	require.Contains(t, string(confirmed), `"confirmed_by":"boss@x.example"`)
	require.Contains(t, string(confirmed), `"set_by":"mcp:a"`)
}
