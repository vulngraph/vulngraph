package jobs

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// A coordinator retried after a failed write plans again under the same run
// id. Its units' jobs must not be skipped as duplicates of the earlier plan's
// still-running ones, so the plan time is part of their unique key; and one
// plan's units agree on it whether the run came from memory or from Postgres.
func TestUnitArgs_EachPlanHasItsOwnUniqueKey(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 123456789, time.UTC)
	first := unitArgs(scopeRun{ID: testRun, ConnectorID: testConnector, StartedAt: t0}, 3)
	replanned := unitArgs(scopeRun{ID: testRun, ConnectorID: testConnector, StartedAt: t0.Add(time.Minute)}, 3)
	assert.NotEqual(t, first.PlannedAt, replanned.PlannedAt, "a replanned run's unit collides with the earlier plan's")

	stored := unitArgs(scopeRun{ID: testRun, ConnectorID: testConnector, StartedAt: t0.Truncate(time.Microsecond)}, 3)
	assert.Equal(t, first, stored, "one plan's units disagree on their key")

	f, ok := reflect.TypeFor[SyncScopeArgs]().FieldByName("PlannedAt")
	assert.True(t, ok)
	assert.Equal(t, "unique", f.Tag.Get("river"), "the plan time is not part of the unique key")
}
