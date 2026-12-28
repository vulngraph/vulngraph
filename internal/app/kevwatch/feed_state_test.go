package kevwatch

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type catalogStub struct {
	has bool
	err error
}

func (c catalogStub) HasCatalog(context.Context) (bool, error) { return c.has, c.err }

// A recorded catalog does not establish coverage of subsequently added findings.
func TestFeedState_KnownOnlyWithAFetchedCatalog(t *testing.T) {
	for name, tc := range map[string]struct {
		state  *FeedState
		known  bool
		reason string
	}{
		"fetched without finding coverage": {state: NewFeedState(true, catalogStub{has: true}), reason: KEVCoverageUnmeasured},
		"feed disabled":                    {state: NewFeedState(false, catalogStub{has: true}), reason: KEVFeedDisabled},
		"never fetched":                    {state: NewFeedState(true, catalogStub{}), reason: KEVCatalogNotFetched},
		"read failed":                      {state: NewFeedState(true, catalogStub{err: errors.New("pg down")}), reason: KEVStateUnread},
		"not wired":                        {state: nil, reason: KEVStateUnread},
	} {
		t.Run(name, func(t *testing.T) {
			known, reason := tc.state.KEVKnown(t.Context())
			require.Equal(t, tc.known, known)
			require.Equal(t, tc.reason, reason)
		})
	}
}
