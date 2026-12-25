package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

type fixedNamer struct {
	name string
	err  error
}

func (f fixedNamer) AccountName(context.Context, connector.Connector) (string, error) {
	return f.name, f.err
}

// The sync hands the collector the account's name; with no name, or a
// failed read, the key stays unset and the anchor is named by its id.
func TestWithAccountName(t *testing.T) {
	c := connector.Connector{ID: "c1", Type: connector.TypeAWS}

	got := withAccountName(context.Background(), fixedNamer{name: "payments-prod"}, c, map[string]string{})
	require.Equal(t, "payments-prod", got[collect.AccountNameConfigKey])

	for name, n := range map[string]fixedNamer{
		"no name":     {},
		"read failed": {name: "stale", err: errors.New("timeout")},
	} {
		got := withAccountName(context.Background(), n, c, map[string]string{})
		_, set := got[collect.AccountNameConfigKey]
		require.False(t, set, name)
	}
}
